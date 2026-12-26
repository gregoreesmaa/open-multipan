# Home Assistant Quickstart (5-Minute Setup)

This guide walks you through installing **Open-MultiPAN** on a **Home Assistant Connect ZBT-2** so it runs **Thread (for Matter)** and **Zigbee** (**Home Assistant ZHA** or **Zigbee2MQTT**) at the same time: back up your networks, install two firmware files, and connect Home Assistant to the stick's two USB ports.

## Before You Start

- **One shared wireless channel (`11..=26`):** Open-MultiPAN is **channel-agnostic** — pick **any** IEEE 802.15.4 channel `11..=26` that matches your Wi-Fi and existing hubs (e.g., Ch 12, **15, 20, or 25**; **avoid 26** due to lower regional TX power / older Zigbee device support). Both Thread and Zigbee just need to share that chosen channel. Do not change your Thread channel if an **Apple HomePod** or **Google Nest** shares your Thread network.
- **Use a USB 2.0 extension cable:** Plug your ZBT-2 into a **black USB 2.0 port** using a **1–2 m USB 2.0 extension cable** to avoid USB 3.0 wireless interference.
- **Unofficial & experimental (voids FCC/CE certification):** Not affiliated with Nabu Casa – switch back to stock firmware before asking Nabu Casa for support. Normally reversible to stock in `< 60 s` over USB (unless power is lost mid-install) via the [Revert to Stock Guide](REVERT_TO_STOCK.md).

## Step 1 – Put Thread and Zigbee on the Same Channel

> [!TIP]
> See the **[Channel Alignment Guide](CHANNEL_ALIGNMENT.md#which-one-should-i-move-which-is-easier)** for full step-by-step Thread, ZHA, and Zigbee2MQTT channel-change instructions and 2.4 GHz Wi-Fi overlap tips, then return to [Step 2](#step-2--back-up-your-networks-2-minutes).

Because one radio can only tune to one channel at a time, both networks must match. **Which one should I move?**

| Your Situation | What to Do | Why |
| :--- | :--- | :--- |
| **Existing Zigbee** + **HA-owned Thread** | **Move Thread to Zigbee's channel** | Thread moves all devices automatically in 5 minutes with zero re-pairing. |
| **Fresh Zigbee** (or leaving DIRIGERA / Hue) **or** Thread is **locked to Apple HomePod / Google Nest** | **Set Zigbee to Thread's channel** | Changing Zigbee live can drop battery sensors; matching Thread during setup is cleaner. |
| **Large existing Zigbee** on one channel + **Apple / Google Thread** locked on another | **Move Zigbee to Thread's channel** | ZHA and Zigbee2MQTT 2.x support live channel changes; plugged-in routers follow automatically, and sleepy battery sensors just need a quick wake or in-place re-pair. *(Optional: only use two separate sticks if you strictly require separate channels simultaneously.)* |

To move a Home Assistant-owned Thread network, go to **Settings → Devices & services → Thread → Configure → click `⋮` next to your OpenThread Border Router → Change channel** and wait **5 minutes** for the scheduled switch to complete.

> [!WARNING]
> **Do not change the Thread channel** if an **Apple HomePod** or **Google Nest** shares your Thread network – they may override the change or split the mesh. Move Zigbee to their channel instead (see [Guide B of the Channel Alignment Guide](CHANNEL_ALIGNMENT.md#guide-b--moving-zigbee-to-a-new-channel), then return to [Step 2](#step-2--back-up-your-networks-2-minutes); only use two separate sticks if you strictly require separate channels simultaneously).

<details>
<summary>Alternative: Move Thread via command line (<code>ot-ctl</code>)</summary>

From Home Assistant SSH (with Protection Mode disabled) or the OpenThread Border Router (OTBR) Web UI (example moving to Channel `15`):

```bash
docker exec app_core_openthread_border_router ot-ctl dataset init active
docker exec app_core_openthread_border_router ot-ctl dataset channel 15
docker exec app_core_openthread_border_router ot-ctl dataset activetimestamp <NEW_TS>
docker exec app_core_openthread_border_router ot-ctl dataset pendingtimestamp <NEW_TS>
docker exec app_core_openthread_border_router ot-ctl dataset delay 60000
docker exec app_core_openthread_border_router ot-ctl dataset commit pending
```

Use a `<NEW_TS>` integer strictly higher than the current `Active Timestamp` shown by `ot-ctl dataset active` (for example, `current + 1` or the current Unix epoch). *(On older Home Assistant OS installs, replace `app_core_openthread_border_router` with `addon_core_openthread_border_router`.)*

Wait ~60–90 seconds, then confirm `docker exec app_core_openthread_border_router ot-ctl channel` reports `15` and `docker exec app_core_openthread_border_router ot-ctl neighbor table` shows your routers back online.

</details>

## Step 2 – Back Up Your Networks (2 Minutes)

> [!TIP]
> See [Step 1 of the Backup & Restore Guide](BACKUP_AND_RESTORE.md#step-1--take-a-full-home-assistant-backup-2-minutes) for click-by-click instructions, including creating a Full Home Assistant Backup and an offline Emergency Kit, then return to [Step 3](#step-3--install-firmware-on-your-zbt-2).

- **Thread:** Copy `/config/.storage/thread.datasets` from Home Assistant and note your active Thread channel.
- **Zigbee (ZHA):** Go to **Settings → Devices & services → Zigbee Home Automation → Configure → Backup and restore → Download backup**, and also copy `/config/zigbee.db`.
- **Zigbee (Zigbee2MQTT):** Use **Settings → Tools → Request Z2M backup → Download Z2M backup** (1-click archive), or copy `coordinator_backup.json` and `database.db` from `/addon_configs/45df7312_zigbee2mqtt/` (Home Assistant OS, Zigbee2MQTT 2.x) or `/config/zigbee2mqtt/` (legacy installs). *(Starting fresh? Skip this.)*

<details>
<summary>Optional: Export raw Thread dataset hex (<code>ot-ctl</code>)</summary>

```bash
docker exec app_core_openthread_border_router ot-ctl dataset active -x | tr -d '\r' | sed -n '1p' > thread_dataset.hex
docker exec app_core_openthread_border_router ot-ctl channel
```

</details>

## Step 3 – Install Firmware on Your ZBT-2

> [!IMPORTANT]
> Stop the **OpenThread Border Router (OTBR)** and **Zigbee2MQTT** add-ons – and **Disable** **ZHA** (**Settings → Devices & services → Zigbee Home Automation → ⋮ → Disable**) – before installing so nothing holds the USB port open.

Pick the method that fits your setup:

- **Web Flasher (Recommended – desktop Chrome / Edge, zero installs):** Open the **[Open-MultiPAN Web Flasher](https://gregoreesmaa.github.io/open-multipan/)**, connect your ZBT-2, select **Install**, and click **Continue**. It flashes both chips in the right order and prints your exact `/dev/serial/by-id/...` paths.
- **1-Command CLI (`zbt2_flash.py` – headless Linux, SSH, Firefox, or Safari):** Install prerequisites once (`pip install pyserial universal-silabs-flasher esptool`), then run:
  ```bash
  python3 scripts/zbt2_flash.py install
  ```
  Auto-downloads the latest release, verifies SHA-256 checksums, flashes both chips in order, and prints your exact Home Assistant port paths.
- **Manual commands (scripting, custom builds, or air-gapped installs):** Expand the section below to flash each chip individually with `universal-silabs-flasher` and `esptool`.

<details>
<summary>Manual flashing commands (advanced)</summary>

Download two files from the [latest release](https://github.com/gregoreesmaa/open-multipan/releases/latest):
1. Radio firmware: [`open_multipan_zbt2.gbl`](https://github.com/gregoreesmaa/open-multipan/releases/latest/download/open_multipan_zbt2.gbl)
2. USB bridge firmware: [`zbt2_multipan_bridge_ncp_merged.bin`](https://github.com/gregoreesmaa/open-multipan/releases/latest/download/zbt2_multipan_bridge_ncp_merged.bin)

Optional: download [`SHA256SUMS.txt`](https://github.com/gregoreesmaa/open-multipan/releases/latest/download/SHA256SUMS.txt) and verify with `sha256sum --ignore-missing -c SHA256SUMS.txt`.

Install the flashing tools once on your computer:

```bash
pip install universal-silabs-flasher esptool pyserial
```

- **Serial port names:** Linux `/dev/ttyACM0` (or `/dev/serial/by-id/...`), macOS `/dev/cu.usbmodem*`, Windows `COMx` (*Device Manager → Ports (COM & LPT)*).
- **Debian / Ubuntu / Homebrew (`PEP 668` `externally-managed-environment`):** Run inside a venv (`python3 -m venv ~/.venvs/zbt2 && source ~/.venvs/zbt2/bin/activate && pip install universal-silabs-flasher esptool pyserial`) or install via `pipx`.
- **`esptool.py` v4.x:** Uses underscores instead of hyphens (`--before default_reset --after watchdog_reset write_flash --flash_mode dio --flash_size 8MB --flash_freq 80m`).
- **Why `--flash-mode dio`:** Ensures safe ROM/bootloader compatibility across all SPI flash chips during flashing; the firmware switches to QIO at runtime.

#### Phase 1 – Radio Firmware (MUST Be First)

```bash
universal-silabs-flasher --device <PORT> flash --firmware open_multipan_zbt2.gbl
```

#### Phase 2 – USB Bridge Firmware (Second)

1. Put the ZBT-2 into update mode using [scripts/zbt2_enter_bootloader.py](../scripts/zbt2_enter_bootloader.py) *(already on Open-MultiPAN? Use [Upgrading to a Newer Release Later](#upgrading-to-a-newer-release-later) instead to preserve your paired Zigbee devices; only target **`if00`** here for an intentional full wipe)*:
   ```bash
   python3 scripts/zbt2_enter_bootloader.py --port <PORT> --mode esp32
   ```
   No repo clone? Trigger download mode directly:
   - **Linux / macOS:**
     ```bash
     python3 -c '
     import serial, time
     port = "/dev/ttyACM0"  # macOS: /dev/cu.usbmodem*
     with serial.Serial(port, baudrate=150, timeout=1) as s:
         time.sleep(0.15)
         for baud in (300, 1200):
             s.baudrate = baud; time.sleep(0.15)
         s.write(b"be"); s.flush(); time.sleep(0.2)
     '
     ```
   - **Windows (PowerShell):**
     ```powershell
     python -c "import serial, time; s=serial.Serial('COM5', 150, timeout=1); time.sleep(0.15); [setattr(s, 'baudrate', b) or time.sleep(0.15) for b in (300, 1200)]; s.write(b'be'); s.flush(); time.sleep(0.2); s.close()"
     ```
2. Wait **2 seconds** (the USB/COM port name may change in download mode – check your port list before running `esptool`), then install the USB bridge firmware (passing `--after watchdog-reset` auto-restarts the ZBT-2 cleanly into MultiPAN mode without unplugging):
   ```bash
   esptool --chip esp32s3 --port <PORT> --before default-reset --after watchdog-reset \
     write-flash --flash-mode dio --flash-size 8MB --flash-freq 80m \
     0x0 zbt2_multipan_bridge_ncp_merged.bin
   ```

</details>

> [!NOTE]
> The ZBT-2's status LED ring stays off on Open-MultiPAN – this is completely normal.

Plug the ZBT-2 into Home Assistant using a **black USB 2.0 port** and a **1–2 m USB 2.0 extension cable**, and verify two USB ports appear (`...-if00` = Thread, `...-if02` = Zigbee):

```bash
ls -l /dev/serial/by-id/*ZBT-2_Open-MultiPAN*
```

<details>
<summary>Optional: Linux / Home Assistant OS <code>udev</code> rules</summary>

Download [`70-open-multipan-zbt2.rules`](https://github.com/gregoreesmaa/open-multipan/releases/latest/download/70-open-multipan-zbt2.rules) to block ModemManager probing on standard Linux and create `/dev/open-multipan-thread` and `/dev/open-multipan-zigbee` symlinks. On Home Assistant OS, ModemManager is not installed, so this is optional (import via `CONFIG/udev/70-open-multipan-zbt2.rules` on a `CONFIG`-labeled FAT32 USB stick under **Settings → System → Hardware → Import from USB**).

</details>

## Step 4 – Connect Thread (`if00`)

In Home Assistant, open **Settings → Add-ons → OpenThread Border Router → Configuration** and set:

```yaml
device: /dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<YOUR_SERIAL>-if00
baudrate: "460800"
flow_control: false
autoflash_firmware: false
```

> [!WARNING]
> Keep `autoflash_firmware: false` and decline any Home Assistant ZBT-2 firmware auto-update prompts so OTBR does not overwrite Open-MultiPAN with stock single-protocol firmware.

Start **OpenThread Border Router** first and confirm your Thread mesh comes online.

## Step 5 – Choose Your Zigbee App (`if02`) – Pick One

Run **either** ZHA **or** Zigbee2MQTT – never both at the same time.

### Path A: Home Assistant ZHA (Recommended)

1. Add this block to `/config/configuration.yaml` (matching your Thread channel) and restart Home Assistant:
   ```yaml
   zha:
     zigpy_config:
       network:
         channel: 15       # Example: replace with any channel 11-26 matching Thread
         channels: [15]
       max_concurrent_requests: 8
       znp_config:
         skip_bootloader: false
   ```
2. > [!IMPORTANT]
   > **New ZHA setup:** Ignore the ZBT-2 auto-discovery popup – it picks `if00` (Thread). Add ZHA manually at **Settings → Devices & services → + Add Integration → Zigbee Home Automation → Enter Manually**, then select `...-if02`, Radio Type **ZNP**, speed **`460800`**, and flow control **`None`**.
3. **Migrating an existing Zigbee network** (see [Restoring Zigbee in ZHA](BACKUP_AND_RESTORE.md#restoring-zigbee-in-zha), then return to [Step 6](#step-6--2-minute-check)):
   - **Existing ZHA:** Re-enable ZHA, then go to **Settings → Devices & services → Zigbee Home Automation → Configure → Backup and restore → Migrate → Migrate to a new adapter → Migrate manually → Upload a manual backup** and select `...-if02` (**ZNP**, `460800`, `None`).
   - **Zero-re-pair from Zigbee2MQTT:** Stop and disable Zigbee2MQTT, then pick **Keep adapter network settings** during ZHA setup. To roll back in `< 2 min`, disable ZHA and restart Zigbee2MQTT – your stick's saved network settings stay intact.

### Path B: Zigbee2MQTT

Keep the **Add-on UI `serial:` box** separate from `configuration.yaml`'s `advanced:` block (modern Home Assistant OS Zigbee2MQTT 2.x uses `/addon_configs/45df7312_zigbee2mqtt/configuration.yaml`; legacy installs use `/config/zigbee2mqtt/configuration.yaml`):

- **Zigbee2MQTT Add-on UI → Configuration → `serial:`:**
  ```yaml
  port: /dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<YOUR_SERIAL>-if02
  adapter: zstack
  baudrate: 460800
  rtscts: false
  ```
- **`configuration.yaml` → `advanced:`:**
  ```yaml
  advanced:
    channel: 15         # Example: replace with any channel 11-26 matching Thread
    transmit_power: 6   # EU/ETSI: 6 dBm; FCC/US: up to 8 dBm
  ```
- **Migrating from existing Zigbee2MQTT:** Copy your backed-up `coordinator_backup.json` and `database.db` into Zigbee2MQTT's data directory and start the add-on – your devices restore automatically with no re-pairing. See [Restoring Zigbee in Zigbee2MQTT](BACKUP_AND_RESTORE.md#restoring-zigbee-in-zigbee2mqtt), then return to [Step 6](#step-6--2-minute-check).

<details>
<summary>Advanced / Legacy: Zigbee2MQTT Spinel Passthrough (<code>adapter: zoh</code>)</summary>

If you specifically want host-side Zigbee (`adapter: zoh`) instead of the onboard NCP:
- Flash [`zbt2_multipan_bridge_merged.bin`](https://github.com/gregoreesmaa/open-multipan/releases/latest/download/zbt2_multipan_bridge_merged.bin) at `0x0` in Phase 2 instead of `zbt2_multipan_bridge_ncp_merged.bin`.
- **Home Assistant OS Add-on UI gotcha:** Leave the add-on UI `serial:` box empty (the Supervisor regex rejects `zoh`) and put both `serial:` and `advanced:` in `configuration.yaml`:
  ```yaml
  serial:
    port: /dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<YOUR_SERIAL>-if02
    adapter: zoh
    baudrate: 460800
    rtscts: false
  advanced:
    channel: 15         # Example: replace with any channel 11-26 matching Thread
    adapter_concurrent: 2
    adapter_delay: 25
    transmit_power: 6
  ```
- Create `zoh_config.json` in your Zigbee2MQTT data directory:
  ```json
  { "ccaBackoffAttempts": 4 }
  ```
- **Switching from `zoh` to `zstack` later:** You **must** do a full `0x0` merged flash (`zbt2_multipan_bridge_ncp_merged.bin`) to install the 8 MB NCP partition table – do not flash `0x29000`/`0x30000` over a passthrough image.

</details>

## Step 6 – 2-Minute Check

1. **Thread online:** **Settings → Devices & services → Thread** shows your border router active on your target channel.
2. **Zigbee online:** ZHA (**Configure**) shows **ZNP** on the same channel – or Zigbee2MQTT (**Settings → About**) shows `zStack3x0` on the same channel – with no reset loops in the logs.
3. **Toggle both:** Turn a Matter-over-Thread device and a Zigbee device on/off back-to-back and confirm both respond promptly.
4. **Restart isolation:** Reload ZHA (**⋮ → Reload**) or restart Zigbee2MQTT and confirm your Thread devices stay online.

Hit a snag? See [Troubleshooting](TROUBLESHOOTING.md).

<details>
<summary>Optional: Thread radio diagnostics (<code>ot-ctl</code>)</summary>

```bash
docker exec app_core_openthread_border_router ot-ctl state        # Expect: leader (or router/child)
docker exec app_core_openthread_border_router ot-ctl channel      # Must match Zigbee channel
docker exec app_core_openthread_border_router ot-ctl router table # Confirm peer routers are online
docker exec app_core_openthread_border_router ot-ctl counters mac # Expect TxErrCca < 5% of TxTotal
```

</details>

## Upgrading to a Newer Release Later

Stop OTBR and Zigbee2MQTT (and disable ZHA), then pick your upgrade method – all three flash the MG24 radio first and update only the bridge firmware on the ESP32-S3 so your paired Zigbee devices are never touched:

- **Web Flasher (Recommended – desktop Chrome / Edge, zero installs):** Open the **[Open-MultiPAN Web Flasher](https://gregoreesmaa.github.io/open-multipan/)** and choose **Upgrade**.
- **1-Command CLI (`zbt2_flash.py` – headless Linux, SSH, Firefox, or Safari):** Install prerequisites once (`pip install pyserial universal-silabs-flasher esptool`), then run:
  ```bash
  python3 scripts/zbt2_flash.py upgrade
  ```
- **Manual commands (scripting, custom builds, or air-gapped installs):** Expand the section below to run the two-phase upgrade directly.

<details>
<summary>Manual upgrade commands (advanced)</summary>

> [!CAUTION]
> **Don't use the `_merged.bin` file (`0x0`) when upgrading** – it overwrites `0x9000` and wipes your paired Zigbee devices. Always enter update mode on **`if00`** only, flash the MG24 radio first, and then flash only the two separate bridge update files (`0x29000` + `0x30000`).

Download `open_multipan_zbt2.gbl`, `zbt2_multipan_bridge_ncp_ota_data_initial.bin`, and `zbt2_multipan_bridge_ncp.bin` from the [latest release](https://github.com/gregoreesmaa/open-multipan/releases/latest) (optional: verify with [`SHA256SUMS.txt`](https://github.com/gregoreesmaa/open-multipan/releases/latest/download/SHA256SUMS.txt)).

1. **Phase 1 – Radio firmware upgrade (`.gbl` – MUST be first):**
   ```bash
   python3 scripts/zbt2_enter_bootloader.py --port <IF00_PORT> --mode mg24
   universal-silabs-flasher --device <IF00_PORT> --probe-methods bootloader:115200 flash --firmware open_multipan_zbt2.gbl
   ```
2. **Phase 2 – USB bridge upgrade (preserves paired devices):**
   ```bash
   python3 scripts/zbt2_enter_bootloader.py --port <IF00_PORT> --mode esp32
   # Wait 2 seconds, then flash only otadata + app:
   esptool --chip esp32s3 --port <PORT> --before default-reset --after watchdog-reset \
     write-flash --flash-mode dio --flash-size 8MB --flash-freq 80m \
     0x29000 zbt2_multipan_bridge_ncp_ota_data_initial.bin \
     0x30000 zbt2_multipan_bridge_ncp.bin
   ```

</details>

## Need to Go Back?

Return your ZBT-2 to official Nabu Casa firmware in `< 60 s` anytime with the [Revert to Stock Guide](REVERT_TO_STOCK.md).
