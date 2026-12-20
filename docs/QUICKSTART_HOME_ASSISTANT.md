# Home Assistant Quickstart (Connect ZBT-2 — 5-Minute Setup)

This guide walks you through flashing **Open-MultiPAN** onto a **Home Assistant Connect ZBT-2** and running stock **OpenThread Border Router (OTBR)** alongside either stock **Home Assistant ZHA (`radio_type: znp`)** or stock **Zigbee2MQTT** (`adapter: zstack` via the onboard ESP32-S3 `zigbee-ncp`, or `adapter: zoh` Spinel passthrough) on a shared IEEE 802.15.4 home channel.

> [!WARNING]
> **Read Before Starting**
> - **Same-channel steady-state requirement:** Thread and Zigbee share one **dynamic home channel (`11..=26`)** set by whichever PAN activates first. Brief off-channel scans (`ot-ctl scan`, Zigbee `touchlink/scan`) work automatically via bounded opportunistic micro-hopping, but continuous cross-channel operation (e.g., Apple HomePod Ch `25` + Zigbee Ch `15`) is physically impossible on a single radio.
> - **Operating envelope:** Single-PHY capacity is governed by **airtime, packet rate, and Wi-Fi overlap** rather than raw device count alone. On a clean, Wi-Fi-free channel (Ch `15`, `20`, or `25`) with on-chip `StormShaper`, expect **an estimated ~150–200 aggregate Thread + Zigbee devices (extrapolated from 76 live devices + 1-hop sim)** comfortably (`< 10–15 pkt/s` combined, `< 5%` CCA fail; verified live on ZBT-2 with **76 devices** at `0.16%` CCA fail and `99.92%` Thread unicast MAC ACK). Split onto two orthogonal radios if sustained CCA failures reach `>= 5%` or 2.4 GHz Wi-Fi overlaps your channel.
> - **Unofficial firmware:** Do not open Nabu Casa support tickets while running Open-MultiPAN. You can revert to official stock firmware in `< 60 s` at any time via [REVERT_TO_STOCK.md](REVERT_TO_STOCK.md).

---

## Step 0: Aligning Your Thread & Zigbee Channel

Because a single half-duplex 802.15.4 radio can only tune to **one channel at a time**, both networks must be on the same channel (**Channels `15`, `20`, or `25`** are best — they sit in the quiet gaps between 20 MHz Wi-Fi channels 1, 6, and 11; **avoid Channel `26`**, which is clamped to `0 dBm` for 2483.5 MHz band-edge compliance and unsupported by some Zigbee devices).

**Which network should you move?**

| Your Situation | Recommended Move | Why |
| :--- | :--- | :--- |
| **Existing Zigbee network** (e.g. Ch 11/15/20/25) + **HA-owned Thread network** | **Move Thread to Zigbee's channel** | Thread has a native **Pending Operational Dataset** mechanism: all Matter-over-Thread devices (including battery sensors) jump to the new channel together automatically in ~30–60 s with **zero re-pairing**. |
| **Fresh Zigbee network** (or migrating off IKEA DIRIGERA / Hue) **OR** Thread is **locked to Apple HomePod** (usually Ch 25) | **Set Zigbee to Thread's channel** | Zigbee's live channel change (`Mgmt_NWK_Update_req`) often drops sleepy battery remotes/sensors and Z2M requires re-forming cleanly anyway. If you're pairing Zigbee fresh, just match `advanced.channel` to Thread's channel. |
| **Large existing Zigbee on Ch 15 + Apple HomePod Thread locked on Ch 25** | **Use two separate radios** | Don't fight it — keep ZBT-2 on one network and add a second `$30` coordinator on the other channel. |

### How to Move Thread Live (Zero Re-Pairing)
In Home Assistant (**Settings → Devices & Services → Thread → Configure → Change channel**), or via `ot-ctl` inside the OTBR add-on (example moving to Channel `15`). On HAOS, prefix `ot-ctl` commands with `docker exec app_core_openthread_border_router` from an SSH session (with Protection Mode disabled) or use the OTBR Web UI:
```bash
docker exec app_core_openthread_border_router ot-ctl dataset init active
docker exec app_core_openthread_border_router ot-ctl dataset channel 15
docker exec app_core_openthread_border_router ot-ctl dataset delay 60000
docker exec app_core_openthread_border_router ot-ctl dataset commit pending
```
Wait ~60–90 seconds and verify `docker exec app_core_openthread_border_router ot-ctl channel` reports `15` and `ot-ctl neighbor table` shows your routers back online.

> [!WARNING]
> **Do not change the Thread channel** if Apple HomePod or Google Nest Thread Border Routers share your Thread fabric — they may override the change or partition the mesh. Move Zigbee to their channel instead, or use two separate radios.

---

## Step 1: 2-Minute Mandatory Backup

Before touching your ZBT-2, save both network credentials off-host so you can restore or revert cleanly:

1. **Thread Active Operational Dataset (`thread_dataset.hex`):**
   - From Home Assistant SSH (or the OTBR Web UI):
     ```bash
     docker exec app_core_openthread_border_router ot-ctl dataset active -x > thread_dataset.hex
     ```
   - Also copy `/config/.storage/thread.datasets` from Home Assistant.
   - Note your active **Thread channel** (`docker exec app_core_openthread_border_router ot-ctl channel`, e.g., `15`) — your Zigbee network must use this same channel.
2. **Zigbee Network Backup (`coordinator_backup.json`):**
   - **Migrating from Home Assistant ZHA:** Go to **Settings → Devices & services → Zigbee Home Automation → Configure → Download backup** (saves the network backup JSON) and also copy `/config/zigbee.db`.
   - **Migrating from Zigbee2MQTT:** Copy `coordinator_backup.json` and `database.db` from `/addon_configs/45df7312_zigbee2mqtt/` (modern HAOS Z2M 2.x) or `/config/zigbee2mqtt/` (legacy installs).
   - **Fresh Zigbee network:** No prior Zigbee backup needed; ZHA or Z2M will create one on first boot.
3. **Choose Your ESP32-S3 Firmware & Download `v0.1.0` Release Assets:**

   Pick **one** ESP32-S3 firmware flavor from the table below:

   | Mode | Zigbee Controller | First-Time Flash (at `0x0`) | In-Place Upgrade (Preserves NVS at `0x9000`) |
   | :--- | :--- | :--- | :--- |
   | **Recommended — Onboard Zigbee 3.0 NCP** | Home Assistant **ZHA (`radio_type: znp`)** or **Zigbee2MQTT (`adapter: zstack`)** | `0x0` [`zbt2_multipan_bridge_ncp_merged.bin`](https://github.com/gregoreesmaa/open-multipan/releases/download/v0.1.0/zbt2_multipan_bridge_ncp_merged.bin) | `0x29000` [`zbt2_multipan_bridge_ncp_ota_data_initial.bin`](https://github.com/gregoreesmaa/open-multipan/releases/download/v0.1.0/zbt2_multipan_bridge_ncp_ota_data_initial.bin) + `0x30000` [`zbt2_multipan_bridge_ncp.bin`](https://github.com/gregoreesmaa/open-multipan/releases/download/v0.1.0/zbt2_multipan_bridge_ncp.bin) |
   | **Optional — Spinel Passthrough** | **Zigbee2MQTT (`adapter: zoh`)** | `0x0` [`zbt2_multipan_bridge_merged.bin`](https://github.com/gregoreesmaa/open-multipan/releases/download/v0.1.0/zbt2_multipan_bridge_merged.bin) | `0x0` [`zbt2_multipan_bridge_merged.bin`](https://github.com/gregoreesmaa/open-multipan/releases/download/v0.1.0/zbt2_multipan_bridge_merged.bin) *(no onboard NVS)* |

   Download the `v0.1.0` release assets directly from [GitHub Releases (`v0.1.0`)](https://github.com/gregoreesmaa/open-multipan/releases/tag/v0.1.0):
   - **EFR32MG24 radio firmware (required for all modes):**
     `https://github.com/gregoreesmaa/open-multipan/releases/download/v0.1.0/open_multipan_zbt2.gbl`
   - **ESP32-S3 Onboard Zigbee 3.0 NCP (Recommended — dual-OTA-ready 8 MB partition layout; `esptool` USB upgrades overwrite `ota_0` in place, while automatic A/B rollback applies to future OTA updates written to `ota_1`):**
     - First-time install: `https://github.com/gregoreesmaa/open-multipan/releases/download/v0.1.0/zbt2_multipan_bridge_ncp_merged.bin`
     - In-place NVS-preserving upgrade:
       - `https://github.com/gregoreesmaa/open-multipan/releases/download/v0.1.0/zbt2_multipan_bridge_ncp_ota_data_initial.bin`
       - `https://github.com/gregoreesmaa/open-multipan/releases/download/v0.1.0/zbt2_multipan_bridge_ncp.bin`
   - **ESP32-S3 Spinel Passthrough (Optional — `zoh` only):**
     `https://github.com/gregoreesmaa/open-multipan/releases/download/v0.1.0/zbt2_multipan_bridge_merged.bin`
   - **Linux / HAOS udev rules:**
     `https://github.com/gregoreesmaa/open-multipan/releases/download/v0.1.0/70-open-multipan-zbt2.rules`
   - **Checksums:**
     `https://github.com/gregoreesmaa/open-multipan/releases/download/v0.1.0/SHA256SUMS.txt` *(verify downloaded files with `sha256sum --ignore-missing -c SHA256SUMS.txt`)*

---

## Step 2: Two-Phase Flash Order (MG24 First → ESP32-S3 Second)

> [!IMPORTANT]
> Always stop the **OpenThread Border Router** and **Zigbee2MQTT** add-ons first — and if using **ZHA**, disable the integration (**Settings → Devices & services → Zigbee Home Automation → ⋮ → Disable**) — so nothing holds the serial port open. Connect the ZBT-2 to a Linux/macOS/Windows machine (or flash from your host) in strict two-phase order: **MG24 `.gbl` first, then ESP32-S3 merged `.bin` second**.

Install the standard flashing tools once:
```bash
pip install universal-silabs-flasher esptool pyserial
```
*(On Debian/Ubuntu/macOS Homebrew with PEP 668 `externally-managed-environment`, run inside a venv: `python3 -m venv ~/.venvs/zbt2 && source ~/.venvs/zbt2/bin/activate && pip install universal-silabs-flasher esptool pyserial`, or install via `pipx`.)*

> [!NOTE]
> **Cross-Platform Serial Ports & `esptool` CLI:**
> - **Linux:** `/dev/ttyACM0` (or `/dev/serial/by-id/...`)
> - **macOS:** `/dev/cu.usbmodem*`
> - **Windows:** `COMx` (check *Device Manager → Ports (COM & LPT)*; run the Python snippet in PowerShell with `python -c "..."` using double quotes around the script and single quotes inside, e.g. `port = 'COM5'`).
> - **`esptool` v5+ vs v4.x & `--flash-mode dio`:** Commands below use `esptool` v5 hyphen syntax; `esptool.py` v4.x uses underscores (`--before default_reset --after watchdog_reset write_flash --flash_mode dio --flash_size 8MB --flash_freq 80m`). `--flash-mode dio` is passed for safe ROM/bootloader compatibility across all SPI flash chips — the ESP-IDF app switches to QIO at runtime.

### Phase 1: Flash EFR32MG24 Radio Firmware (`open_multipan_zbt2.gbl`)

While the ZBT-2 is still running stock ESP32-S3 bridge firmware (single port, e.g. `/dev/ttyACM0`, `/dev/cu.usbmodem*`, or `COM5`), flash the MG24 `.gbl` through the intact Silicon Labs Gecko Bootloader:

```bash
universal-silabs-flasher --device /dev/ttyACM0 flash \
  --firmware open_multipan_zbt2.gbl
```

*(The Gecko Bootloader at `0x08000000..0x08005FFF` is never modified.)*

### Phase 2: Flash ESP32-S3 Firmware (Onboard Zigbee 3.0 NCP or Spinel Passthrough)

Use the binary you chose in the Step 1 table above.

> [!TIP]
> **Dual-OTA-Ready 8 MB Partition Layout:** The onboard `zigbee-ncp` image uses a **dual-OTA-ready 8 MB partition layout** (`nvs` at `0x9000` 128 KB, `otadata` at `0x29000` 8 KB, `ota_0` at `0x30000` 2 MB, `ota_1` at `0x230000` 2 MB) with ESP-IDF automatic boot rollback — note that `esptool` USB upgrades overwrite `ota_0` in place, whereas automatic A/B rollback applies to future OTA updates written to `ota_1`, rolling back to the previous working slot without losing your Zigbee NVS keys if an OTA image fails to boot cleanly.

1. Put the ESP32-S3 into **USB-OTG ROM Download Mode (`303a:0009`)** using the `150 → 300 → 1200` magic baudrate sequence + `'be'` command (no need to open the case). **Note:** On an already-flashed Open-MultiPAN ZBT-2, `150 → 300 → 1200` command mode works **only on `if00`** (CDC 0), never on `if02`:
   - **Linux / macOS:**
     ```bash
     python3 -c '
     import serial, time
     port = "/dev/ttyACM0"  # macOS: /dev/cu.usbmodem*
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
   - **Windows (PowerShell):**
     ```powershell
     python -c "import serial, time; port='COM5'; [((s:=serial.Serial(port, b)), time.sleep(0.15), s.close(), time.sleep(0.15)) for b in (150,300,1200)]; s=serial.Serial(port, 115200, timeout=1); s.write(b'be'); time.sleep(0.2); s.close()"
     ```
   > [!TIP]
   > **Cross-Platform Helper Script:** If you cloned this repository, you can skip the inline Python/PowerShell snippets above and use [scripts/zbt2_enter_bootloader.py](../scripts/zbt2_enter_bootloader.py) on Linux, macOS, or Windows:
   > ```bash
   > python3 scripts/zbt2_enter_bootloader.py --port <IF00_PORT> --mode {mg24|esp32|stats}
   > ```
   > Use `--mode esp32` here for ESP32-S3 ROM Download Mode (`--mode mg24` enters the MG24 Gecko Bootloader; `--mode stats` queries live bridge telemetry).
2. Wait ~2 seconds for the ZBT-2 to re-enumerate as **`303a:0009`** (ESP32-S3 ROM Download Mode), then flash your chosen binary (replace `<PORT>` with the ROM download port, e.g. `/dev/ttyACM0`, `/dev/cu.usbmodem*`, or `COM5`). Always pass **`--after watchdog-reset`** — because the ZBT-2 uses the ESP32-S3 USB-OTG peripheral (`303a:0009`), a standard `hard-reset` leaves it stuck in ROM download mode, whereas `--after watchdog-reset` triggers a clean chip reset so the ZBT-2 re-enumerates straight to **`303a:831a`** with no physical USB replug required:
   - **Recommended — First-time Onboard Zigbee 3.0 NCP install (merged factory image at `0x0`):**
     ```bash
     esptool --chip esp32s3 --port <PORT> --before default-reset --after watchdog-reset \
       write-flash --flash-mode dio --flash-size 8MB --flash-freq 80m \
       0x0 zbt2_multipan_bridge_ncp_merged.bin
     ```
   - **Recommended — In-place Onboard Zigbee 3.0 NCP upgrade (preserves Zigbee NVS at `0x9000`):**
     > [!CAUTION]
     > **NEVER erase or overwrite `0x9000` (NVS)** when upgrading an existing onboard `zigbee-ncp` installation — `0x9000..0x28FFF` stores your Zigbee network keys, frame counters, and device table. Flash only `zbt2_multipan_bridge_ncp_ota_data_initial.bin` (`0x29000`) and `zbt2_multipan_bridge_ncp.bin` (`0x30000`). *(Remember: trigger `150 → 300 → 1200` + `'be'` on **`if00`** only.)*
     ```bash
     esptool --chip esp32s3 --port <PORT> --before default-reset --after watchdog-reset \
       write-flash --flash-mode dio --flash-size 8MB --flash-freq 80m \
       0x29000 zbt2_multipan_bridge_ncp_ota_data_initial.bin \
       0x30000 zbt2_multipan_bridge_ncp.bin
     ```
   - **Optional — Spinel Passthrough install (`adapter: zoh` only, merged factory image at `0x0`):**
     ```bash
     esptool --chip esp32s3 --port <PORT> --before default-reset --after watchdog-reset \
       write-flash --flash-mode dio --flash-size 8MB --flash-freq 80m \
       0x0 zbt2_multipan_bridge_merged.bin
     ```
   - **Upgrading MG24 `.gbl` later (already on Open-MultiPAN):**
     Stop OTBR/Z2M (and disable ZHA), trigger Gecko Bootloader on **`if00`**, and flash the new `.gbl`:
     ```bash
     python3 scripts/zbt2_enter_bootloader.py --port <IF00> --mode mg24
     universal-silabs-flasher --device <IF00> --probe-method bootloader flash --firmware open_multipan_zbt2.gbl
     ```
3. With `--after watchdog-reset`, the ZBT-2 automatically re-enumerates as **`303a:831a`** without a physical replug. When connecting it to your Home Assistant host, use a **1–2 m shielded USB 2.0 extension cable** plugged into a **USB 2.0 black port** on Raspberry Pi 5 to avoid USB 3.0 2.4 GHz EMI, and verify two USB CDC interfaces appear:
   ```bash
   ls -l /dev/serial/by-id/*ZBT-2_Open-MultiPAN*
   # Expect:
   #   ...-if00  -> Thread (OTBR, Spinel IID 0)
   #   ...-if02  -> Zigbee (onboard zigbee-ncp ZNP for ZHA znp / Z2M zstack, or Spinel IID 1 for zoh)
   ```

*(Optional udev rule: On **standard Linux**, install `70-open-multipan-zbt2.rules` to block ModemManager `AT\r` probing and create `/dev/open-multipan-thread` / `/dev/open-multipan-zigbee` symlinks. On **HAOS**, ModemManager is not installed, so the rule is optional — install it via `CONFIG/udev/70-open-multipan-zbt2.rules` on a FAT32 USB stick labeled `CONFIG` + **Settings → System → Hardware → Import from USB** only if you prefer those short symlinks over `/dev/serial/by-id/...`.)*

---

## Step 3: Configure OpenThread Border Router (`if00`)

In Home Assistant → **Settings → Add-ons → OpenThread Border Router → Configuration**:

```yaml
device: /dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<YOUR_SERIAL>-if00
baudrate: "460800"
flow_control: false
```

Start the **OTBR** add-on first and confirm your Thread mesh comes online on your target channel (e.g., Channel `15`).

---

## Step 4: Configure Zigbee on `if02` (Zigbee2MQTT or Home Assistant ZHA)

Open-MultiPAN supports **Home Assistant ZHA (`radio_type: znp`)** and **Zigbee2MQTT (`adapter: zstack`)** as first-class controllers on `if02` via the onboard ESP32-S3 `zigbee-ncp` (`zigbee-host v0.2.4` / `84e9ec4`), plus Spinel passthrough (`adapter: zoh`). Run **only one** Zigbee controller at a time against `if02`.

### Option A: Onboard ESP32-S3 `zigbee-ncp` — Home Assistant ZHA (`radio_type: znp`)

When running the onboard `zigbee-ncp` firmware (`-DZBT2_ZIGBEE_NCP=1` / `CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP=y`, `zigbee-host v0.2.4` / `84e9ec4`), the ESP32-S3 speaks TI Z-Stack 3.30 ZNP natively on `if02` for stock Home Assistant ZHA (`zigpy-znp`):

1. **Add recommended ZHA settings to `/config/configuration.yaml`** and restart Home Assistant before adding ZHA:
   ```yaml
   zha:
     zigpy_config:
       network:
         channel: 15               # MUST match your OTBR Thread home channel
         channels: [15]
       max_concurrent_requests: 8
       znp_config:
         skip_bootloader: false
   ```
2. **Add the ZHA integration on `...-if02`:**
   > [!IMPORTANT]
   > **ZBT-2 Auto-Discovery Gotcha (`0x303A:0x831A`):** Home Assistant's `homeassistant_connect_zbt2` discovery matches VID/PID `0x303A:0x831A` on **`if00`** (which serves OTBR Spinel, not ZNP). Ignore any auto-discovered ZBT-2 prompt on `if00` — go to **Settings → Devices & services → + Add Integration → Zigbee Home Automation**, choose **Enter Manually** (or explicitly pick **`...-if02`**), and select:
   - **Serial device path:** `/dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<YOUR_SERIAL>-if02`
   - **Radio Type:** **ZNP** (`radio_type: znp`)
   - **Port speed:** `460800`
   - **Data flow control:** `None`
3. **Migrating an Existing Zigbee Network to ZHA:**
   - **Existing ZHA → Open-MultiPAN ZHA (`radio_type: znp`):** Re-enable ZHA if needed, then go to **Settings → Devices & services → Zigbee Home Automation → Configure → Migrate Radio → Upload manual backup**. Select your Step 1 ZHA JSON backup and point it to `/dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<YOUR_SERIAL>-if02` with **Radio Type: ZNP (`radio_type: znp`)**, speed `460800`, flow control `None`.
   - **Zero-re-pair migration from Zigbee2MQTT (`reuse_settings`) & `< 2 min` rollback:** Stop and disable the **Zigbee2MQTT** add-on first. In ZHA's **Network Formation** step, choose **Keep radio network settings** (`reuse_settings`). Because Z2M (`adapter: zstack`) and ZHA (`radio_type: znp`) share the same Z-Stack 3.30 ZNP NV layout stored in ZBT-2 NVS (`0x9000`), ZHA adopts your existing network key, PAN ID, channel, frame counters, and device/link-key tables with **zero re-pairing**. To roll back to Zigbee2MQTT at any time, disable/remove ZHA and start Zigbee2MQTT — ZBT-2 NVS (`0x9000`) stays intact and compatible with both.

### Choosing Zigbee2MQTT Mode: Onboard NCP (`zstack`) vs. Spinel Passthrough (`zoh`)

| Dimension | Onboard NCP (`adapter: zstack`) — Recommended | Spinel Passthrough (`adapter: zoh`) |
| :--- | :--- | :--- |
| **HAOS Add-on UI Support** | Native (`zstack` accepted in add-on UI) | Requires manual `configuration.yaml` (`zoh` rejected by UI regex) |
| **ZHA Compatibility** | Dual-client (`radio_type: znp` + `zstack`) | Z2M only |
| **Burst Protection** | Built-in on-chip Rust `StormShaper` | Requires external `z2m-storm-shaper` JS + `adapter_concurrent`/`adapter_delay` |
| **Network Key Storage** | ESP32-S3 NVS (`0x9000`, `128 KB`) | Host-side (`coordinator_backup.json` only) |

> [!WARNING]
> **Switching from `zoh` (Passthrough) to `zstack` (Onboard NCP):** You **must** perform a **full `0x0` merged flash** (`zbt2_multipan_bridge_ncp_merged.bin`) to install the dual-OTA-ready 8 MB partition table (`nvs` at `0x9000`, `otadata` at `0x29000`, `ota_0` at `0x30000`). Do not flash only `0x29000`/`0x30000` over a passthrough partition table.

### Option B: Onboard ESP32-S3 `zigbee-ncp` — Zigbee2MQTT (`adapter: zstack`)

With the onboard `zigbee-ncp` firmware (`-DZBT2_ZIGBEE_NCP=1`), **`adapter: zstack` works directly in the stock HAOS Zigbee2MQTT add-on UI**. Keep the add-on UI `serial` box separate from `configuration.yaml`'s `advanced:` block (pasting `advanced:` into the add-on UI triggers a Supervisor schema validation error):

- **HAOS Zigbee2MQTT Add-on UI → Configuration → `serial:`:**
  ```yaml
  port: /dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<YOUR_SERIAL>-if02
  adapter: zstack
  baudrate: 460800
  rtscts: false
  ```
- **Zigbee2MQTT `configuration.yaml`** (`/addon_configs/45df7312_zigbee2mqtt/configuration.yaml` on modern HAOS Z2M 2.x, or `/config/zigbee2mqtt/configuration.yaml` on legacy installs):
  ```yaml
  advanced:
    channel: 15                 # MUST match your OTBR Thread home channel
    transmit_power: 6           # EU/ETSI: 6 dBm (+4.16 dBi dipole ~= 10 dBm EIRP); FCC/US: <= 8 dBm
    # adapter_concurrent / adapter_delay: onboard zstack already runs StormShaper on-chip, so
    # Z2M defaults work well (unlike zoh below, which requires adapter_concurrent: 2 & adapter_delay: 25).
  ```
- **Existing Z2M → Open-MultiPAN Z2M migration:** Copy your Step 1 `coordinator_backup.json` and `database.db` into your Z2M data directory (`/addon_configs/45df7312_zigbee2mqtt/` on modern HAOS Z2M 2.x, or `/config/zigbee2mqtt/` on legacy installs). On first start against fresh ESP32-S3 NVS, `zigbee-herdsman` automatically restores your coordinator IEEE, PAN ID, channel, network key, and frame counters into NVS with zero re-pairing.

### Option C: Spinel Passthrough — Zigbee2MQTT (`adapter: zoh`)

> [!IMPORTANT]
> **HAOS Add-on UI Schema Gotcha (`zoh` only):** The official Home Assistant Zigbee2MQTT add-on UI validation regex (`zstack|deconz|zigate|ezsp|ember|zboss`) currently rejects `zoh` if entered in the Supervisor add-on UI `serial` box. **Leave the add-on UI `serial` field empty** and configure `serial:` directly in `configuration.yaml` (`/addon_configs/45df7312_zigbee2mqtt/configuration.yaml` on Z2M 2.x or `/config/zigbee2mqtt/configuration.yaml` on legacy installs). Zigbee2MQTT `2.14.4+` (`zigbee-herdsman 11.3.0+`) loads `adapter: zoh` cleanly from `configuration.yaml`.

#### 4.1 `configuration.yaml` (`zoh` mode)

Set `channel` to match your Thread channel (e.g., `15`), bind to `-if02`, and apply the MultiPAN concurrency/pacing settings (`zoh` runs the Zigbee stack on the host over Spinel without on-chip `StormShaper`, so `adapter_concurrent: 2` and `adapter_delay: 25` are required to prevent starving Thread CSL / Enh-Ack):

```yaml
serial:
  port: /dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<YOUR_SERIAL>-if02
  adapter: zoh
  baudrate: 460800
  rtscts: false

advanced:
  channel: 15                 # MUST match your OTBR Thread channel
  adapter_concurrent: 2       # Bounds simultaneous Zigbee transactions on shared radio
  adapter_delay: 25           # 25 ms pacing prevents starving Thread CSL / Enh-Ack
  transmit_power: 6           # EU/ETSI: 6 dBm (+4.16 dBi dipole ~= 10 dBm EIRP); FCC/US: <= 8 dBm. Firmware enforces region-aware clamp (<= 6 dBm EU/default, <= 8 dBm US/FCC, <= 0 dBm Ch 26).
  enable_external_js: true    # Optional: required only if installing storm_shaper.mjs
```

#### 4.2 `zoh_config.json`

Create `zoh_config.json` in your Z2M data directory (the filename read by `zigbee-herdsman`'s `ZoHAdapter` — note: `stack_config.json` is for the Ember adapter and is ignored by `zoh`) to give Zigbee CSMA-CA sufficient CCA backoff retries on a shared Thread/Zigbee channel:

```json
{
  "ccaBackoffAttempts": 4
}
```

### Whole-Home Burst Protection (`StormShaper`)

Onboard `zigbee-ncp` includes the on-chip Rust **`StormShaper`** (Two-Gear 9 s BTT governor + unicast/groupcast coalescing) built directly into `zigbee-host` — it applies automatically to both **Home Assistant ZHA (`radio_type: znp`)** and **Zigbee2MQTT (`adapter: zstack`)** whenever Zigbee groups are defined, with no external JS extension required. (For Spinel passthrough `adapter: zoh`, the standalone [z2m-storm-shaper](https://github.com/gregoreesmaa/z2m-storm-shaper) repository remains available.)

Start the **Zigbee2MQTT** add-on (or confirm **ZHA** is enabled and loaded).

---

## Step 5: 5-Minute Verification Checklist

Run through these five quick checks to confirm healthy dual-protocol operation:

1. **Thread State & Channel:**
   ```bash
   # From HAOS SSH (or run bare `ot-ctl ...` inside the OTBR container / OTBR Web UI):
   docker exec app_core_openthread_border_router ot-ctl state        # Expect: leader (or router/child)
   docker exec app_core_openthread_border_router ot-ctl channel      # Expect: 15 (must match Zigbee channel)
   docker exec app_core_openthread_border_router ot-ctl router table # Confirm peer routers are online with healthy LQ In/Out
   ```
2. **Thread MAC Error Counters:**
   ```bash
   docker exec app_core_openthread_border_router ot-ctl counters mac
   # Check RxErrFcs == 0 (or negligible) and TxErrCca < 5% of TxTotal
   ```
3. **Zigbee Controller Health:**
   - **Home Assistant ZHA:** Open **Settings → Devices & services → Zigbee Home Automation → Configure** and confirm the radio type is **ZNP**, channel matches OTBR (e.g., `15`), and devices respond cleanly with zero ZNP reset loops in HA logs.
   - **Zigbee2MQTT:** Open the Zigbee2MQTT UI → **Settings → About** and confirm coordinator type is **`zStack3x0`** (onboard `zigbee-ncp` mode) or **`ZigbeeOnHost`** (`zoh` passthrough mode) on the **exact same home channel** as OTBR, with `Zigbee2MQTT started!` and zero `Spinel` / `ZNP` reset loops.
4. **Concurrent Actuation Test:**
   - Toggle a Matter-over-Thread device and a Zigbee device back-to-back; confirm both respond promptly and `ot-ctl state` stays unchanged.
5. **Restart Isolation Test:**
   - Restart **Zigbee2MQTT** (or reload **ZHA** via **Settings → Devices & services → Zigbee Home Automation → ⋮ → Reload**) while pinging or reading a Thread device — Thread should stay `leader` with zero dropouts thanks to per-IID `SoftResetIid` isolation.

If anything goes wrong or you want to return to official firmware, follow [docs/REVERT_TO_STOCK.md](REVERT_TO_STOCK.md) (`< 60 s`).
