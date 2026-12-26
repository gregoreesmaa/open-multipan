# Troubleshooting & FAQ

> **Quick cheat sheet:** Your ZBT-2 exposes two USB ports – **`...-if00` is Thread** and **`...-if02` is Zigbee**:
> `/dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<SERIAL>-if00` (Thread) and `-if02` (Zigbee).

---

## 1. Home Assistant picked the wrong USB port for Zigbee

When you plug in the ZBT-2, Home Assistant's auto-discovery popup for ZHA usually grabs the first port (`-if00`), which belongs to Thread. Accepting it causes ZHA to fail or fight with OpenThread Border Router (OTBR).

**Fix:** Ignore the auto-discovery popup and add ZHA manually:
1. Go to **Settings → Devices & services → Add Integration → Zigbee Home Automation → Enter Manually**.
2. Choose your **`-if02`** port (`/dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<SERIAL>-if02`).
3. Set **Radio type** to `ZNP`, **Speed** to `460800`, and **Data flow control** to `None`.
4. In the **OTBR** add-on, make sure the device is set to **`-if00`**.

---

## 2. Weak signal, slow pairing, or dropouts (especially on Raspberry Pi 5)

USB 3.0 ports and cables leak radio noise across the exact 2.4 GHz band used by Thread and Zigbee, causing failed pairings and random sensor dropouts.

**Fix:**
1. Plug the ZBT-2 into a **black USB 2.0 port** (not a blue USB 3.0 port).
2. Connect it through a **1–2 m shielded USB 2.0 extension cable** so the stick sits away from the Pi, SSDs/NVMe HATs, and Wi-Fi routers.

> [!NOTE]
> **Legacy Aqara/Xiaomi battery sensors:** Some older Aqara end devices (`MCCGQ11LM`/`WSDCGQ11LM`/`RTCGQ11LM`) hard-pin their parent to coordinator `0x0000` (or lack standard NWK Rejoin) and may fail to re-route after a coordinator migration or channel move. Do an in-place re-pair (press the pairing button while Permit Join is active *without deleting* the device) via a nearby always-on mains router; entity IDs stay intact. See [What Happens to Your Devices](CHANNEL_ALIGNMENT.md#what-happens-to-your-devices) for sticky sensor recovery steps.

<details>
<summary>How to check your local 2.4 GHz noise floor</summary>

Run a live 16-channel energy scan from the OTBR container:

```bash
docker exec app_core_openthread_border_router ot-ctl scan energy
```

Quiet channels typically read `-80 dBm` to `-95 dBm`. Readings above `-65 dBm` point to nearby USB 3.0 noise or overlapping 2.4 GHz Wi-Fi.

</details>

---

## 3. Can Thread and Zigbee use different channels?

**No – keep both Thread and Zigbee on the same channel** (for example, Channel 15 or Channel 25, away from your 2.4 GHz Wi-Fi channels 1, 6, and 11). The ZBT-2 has one radio chip, so running two different steady-state channels continuously is not supported.

If you already have an Apple HomePod, Apple TV, or Google Nest Thread network on another channel, do **not** try to override it with a Pending Operational Dataset – move Zigbee (and Home Assistant's Thread credentials) to match their channel instead (only use two separate sticks if you strictly require separate channels simultaneously).

For the full live migration guide – including why channel changes are not just a variable flip, [coordinated dual-mesh timing](CHANNEL_ALIGNMENT.md#coordinated-dual-mesh-timing-moving-thread-and-zigbee-together) (**Thread first → Zigbee at `T = delay - 10 s`**), waking **sticky Aqara/IKEA/Tuya battery sensors**, and **Zigbee2MQTT `advanced.channel:` traps** – see [CHANNEL_ALIGNMENT.md](CHANNEL_ALIGNMENT.md) (start with [Which One Should I Move?](CHANNEL_ALIGNMENT.md#which-one-should-i-move-which-is-easier)).

<details>
<summary>What about off-channel scans?</summary>

The radio firmware uses bounded opportunistic micro-hopping (`12 ms` listen, `20 ms` ceiling, `150 ms` cooldown) strictly for brief scans like `ot-ctl scan energy` and Zigbee Touchlink, snapping right back to the shared home channel so Thread isn't starved.

</details>

---

## 4. My stick won't reconnect after a firmware update

**Fix:** **Unplug and replug the USB cable.**

When flashing the USB bridge chip (ESP32-S3), standard `esptool` resets don't reboot the chip automatically. Passing `--after watchdog-reset` avoids this and lets the ZBT-2 reconnect on its own.

<details>
<summary>Remote reboot & recommended upgrade command (no unplugging)</summary>

If the stick is stuck in download mode (`303a:0009`) on a remote machine, reboot it without reflashing:

```bash
esptool --chip esp32s3 --port <PORT> --after watchdog-reset chip-id
```

Recommended ESP32-S3 upgrade command (never overwrite `0x9000` – use the two separate update files below, not `_merged.bin`, so your paired Zigbee devices stay intact):

```bash
esptool --chip esp32s3 --port <PORT> --before default-reset --after watchdog-reset \
  write-flash --flash-mode dio --flash-size 8MB --flash-freq 80m \
  0x29000 zbt2_multipan_bridge_ncp_ota_data_initial.bin \
  0x30000 zbt2_multipan_bridge_ncp.bin
```

</details>

---

## 5. Flash command says `command not found` or `unrecognized arguments`

`esptool` v5 switched from `esptool.py` with underscores to `esptool` with hyphens. Match your command to the version you have (`python3 -m esptool version`):

- **v5+:** `esptool --chip esp32s3 --port <PORT> --before default-reset --after watchdog-reset write-flash --flash-mode dio --flash-size 8MB --flash-freq 80m 0x29000 <OTA_DATA> 0x30000 <APP_BIN>`
- **v4.x:** `esptool.py --chip esp32s3 --port <PORT> --before default_reset --after watchdog_reset write_flash --flash_mode dio --flash_size 8MB --flash_freq 80m 0x29000 <OTA_DATA> 0x30000 <APP_BIN>`

---

## 6. Zigbee2MQTT rejects my adapter setting

With Open-MultiPAN's default onboard Zigbee firmware, you don't need special workarounds – just select **`adapter: zstack`** on your **`-if02`** port in the Zigbee2MQTT add-on settings.

<details>
<summary>Using the legacy host-mode (zoh) build instead?</summary>

The Zigbee2MQTT add-on UI rejects `zoh`. Edit `/addon_configs/45df7312_zigbee2mqtt/configuration.yaml` (or `/config/zigbee2mqtt/configuration.yaml`) directly and leave the add-on UI's `serial` block blank:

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

> [!CAUTION]
> **Z2M `advanced.channel:` traps:** Never change `advanced.channel` on the same boot as restoring `coordinator_backup.json`, always back up `database.db`/`configuration.yaml`/`coordinator_backup.json` while preserving `network_key`, and do not leave a stale `advanced.channel:` pinned across restarts. See [Option 2 – Zigbee2MQTT 2.x](CHANNEL_ALIGNMENT.md#option-2--zigbee2mqtt-2x).

</details>

---

## 7. Random disconnects on Linux / Docker (Ubuntu, Debian, Fedora)

*Home Assistant OS users can skip this.* On standard Linux hosts, `ModemManager` probes new USB serial ports with `AT` commands, disrupting Thread/Zigbee traffic and flashing. Install [udev/70-open-multipan-zbt2.rules](../udev/70-open-multipan-zbt2.rules) to stop probing, disable USB autosuspend, and create `/dev/open-multipan-thread` + `/dev/open-multipan-zigbee` symlinks:

```bash
sudo cp udev/70-open-multipan-zbt2.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules
sudo udevadm trigger
```

---

## 8. The ZBT-2 status LED is completely off – is my stick alive?

**Yes – a dark LED ring is completely normal on Open-MultiPAN.** The firmware intentionally omits the status LED driver so all radio and bridge resources stay focused on Thread and Zigbee.

Quick 3-step check to confirm your stick is alive:
1. **Check USB ports:** Confirm both `...-if00` (Thread) and `...-if02` (Zigbee) appear (`ls -l /dev/serial/by-id/*ZBT-2_Open-MultiPAN*`).
2. **Check Home Assistant:** Open **Settings → System → Hardware → All Hardware** and look for your `Open-MultiPAN` serial entries.
3. **Run the status check:** From a computer with the stick attached, run `python3 scripts/zbt2_flash.py status`.

---

## 9. My `-if02` port disappeared (reverted to a single `Nabu_Casa_ZBT-2` port)

If your stick suddenly shows up as a single `/dev/serial/by-id/usb-Nabu_Casa_ZBT-2_*` port instead of `-if00` and `-if02`, Home Assistant or the OpenThread Border Router (OTBR) add-on auto-flashed stock single-protocol firmware over Open-MultiPAN.

**Fix:**
1. Open **Settings → Add-ons → OpenThread Border Router → Configuration** and make sure `autoflash_firmware: false` is set, then decline any Home Assistant ZBT-2 firmware update prompts.
2. Stop OTBR (and ZHA/Zigbee2MQTT), then re-install Open-MultiPAN using the [Web Flasher](https://gregoreesmaa.github.io/open-multipan/) or `python3 scripts/zbt2_flash.py install` (see [Quickstart Step 3](QUICKSTART_HOME_ASSISTANT.md#step-3--install-firmware-on-your-zbt-2)).

---

## 10. What to include in a bug report

Before opening an issue (using [zbt2_runtime_bug.yml](../.github/ISSUE_TEMPLATE/zbt2_runtime_bug.yml)), please include:

- **Versions:** ZBT-2 firmware versions, Home Assistant Core, and OTBR / ZHA / Zigbee2MQTT versions.
- **Setup:** Your Thread & Zigbee channels and host hardware (e.g., Raspberry Pi 5 + 1 m USB 2.0 extension).
- **Logs:** Relevant errors from **Settings → System → Logs** in Home Assistant.

<details>
<summary>Optional diagnostic commands for faster debugging</summary>

**1. Live OTBR health check ([scripts/zbt2_canary_check.py](../scripts/zbt2_canary_check.py)):**
```bash
python3 scripts/zbt2_canary_check.py --live-otbr --ssh user@homeassistant.local
```

**2. Live ZBT-2 bridge counters, radio telemetry & channel status (stop OTBR briefly first – closing `-if00` after `>= 250 ms` drops DTR and triggers Thread `RESET_STACK`):**
```bash
python3 scripts/zbt2_enter_bootloader.py --port /dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<SERIAL>-if00 --mode stats --json
python3 scripts/zbt2_enter_bootloader.py --port /dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<SERIAL>-if00 --mode telem
python3 scripts/zbt2_channel.py status --port /dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<SERIAL>-if00
```
See [CLI Helper & Bridge Diagnostics](CHANNEL_ALIGNMENT.md#cli-helper--bridge-diagnostics) for field descriptions and the emergency `force` override.

**3. Container & Zigbee debug logs:**
```bash
docker logs app_core_openthread_border_router --tail 200 2>&1
docker exec app_core_openthread_border_router ot-ctl state
docker exec app_core_openthread_border_router ot-ctl channel
docker exec app_core_openthread_border_router ot-ctl counters mac
docker exec app_core_openthread_border_router ot-ctl rcp version
```
- **ZHA:** Enable debug logging for `zha`, `zigpy`, and `zigpy_znp` while reproducing.
- **Zigbee2MQTT:** Set `advanced.log_level: debug` and run `docker logs app_45df7312_zigbee2mqtt --tail 200 2>&1`.

*(On older Home Assistant OS installs, replace `app_*` container names with `addon_*`.)*

</details>
