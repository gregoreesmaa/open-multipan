# Zero-Re-Pair Exit & Rollback Runbook (Splitting to Two Dedicated Sticks)

This runbook moves your Home Assistant setup off **Open-MultiPAN** (single Connect ZBT-2 sharing one channel) onto **two dedicated USB radios** on separate, orthogonal 2.4 GHz channels – with **zero device re-pairing**.

> [!TIP]
> **When to split onto dual sticks:** Stay on Open-MultiPAN if your deployment is healthy (`< 5%` CCA failures, clean delivery). Split onto two sticks if you see **sustained CCA failures `>= 5%`**, **p99 actuation latency `> 250 ms`**, heavy broadcast storms / dense high-rate telemetry, devices that refuse to share one channel, or if you want official Nabu Casa support with Thread on **Apple Ch 25** and Zigbee on **Ch 15**.

---

## Target Topology & Channel Plan

Pick two non-overlapping IEEE 802.15.4 channels matched to your 20 MHz 2.4 GHz Wi-Fi layout:

| Stick | Role | Recommended Channel | Firmware |
| :--- | :--- | :--- | :--- |
| **Stick #1 (existing ZBT-2)** | **Thread** (OTBR / Matter) | **Ch 25** *(matches Apple HomePod Mini)* or **Ch 15** | Official Nabu Casa `zbt2_openthread_rcp_*.gbl` |
| **Stick #2 (new Zigbee radio)** | **Zigbee** (ZHA or Zigbee2MQTT) | **Ch 15** *(orthogonal to Ch 25)* or **Ch 20** | Stock Zigbee coordinator (`znp`/`zstack` or `ember`) |

> [!WARNING]
> **Never leave two Zigbee coordinators powered on with the same network keys / IEEE address.** Complete the cutover sequentially: back up and stop Open-MultiPAN first, then bring up Stick #2.

---

## Step 1: Capture Complete Backups (Before Touching Hardware)

1. **Full Home Assistant backup:** **Settings → System → Backups → Backup now → Manual backup** (include Core + OTBR + Zigbee2MQTT if used), download the `.tar` and **Emergency kit** off-box.
2. **Thread active dataset:**
   - **UI:** **Settings → Devices & services → Thread → Configure → ⓘ** next to your preferred network → copy the **Active Dataset TLVs** string.
   - **CLI (optional):**
     ```bash
     docker exec app_core_openthread_border_router ot-ctl dataset active -x | tr -d '\r' | sed -n '1p' > thread_dataset.hex
     ```
3. **Zigbee backup:**
   - **ZHA:** **Settings → Devices & services → Zigbee Home Automation → Configure → Backup and restore → Download backup** → save `ZHA backup <timestamp>.json` (verify the filename does **not** start with `Incomplete ZHA backup`).
   - **Zigbee2MQTT:** **Stop Zigbee2MQTT cleanly first** so it flushes fresh frame counters to disk, then copy `coordinator_backup.json`, `database.db`, and `configuration.yaml` from `/addon_configs/45df7312_zigbee2mqtt/` (Home Assistant OS, Zigbee2MQTT 2.x) or `/config/zigbee2mqtt/` (legacy installs) – or trigger **Settings → Tools → Request Z2M backup → Download Z2M backup** before stopping.
4. **Optional CLI check:** Validate your ZHA (`ZHA backup <timestamp>.json`) or Zigbee2MQTT (`coordinator_backup.json`) backup JSON:
   ```bash
   python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); req=("coordinator_ieee","pan_id","extended_pan_id","channel","network_key"); miss=[k for k in req if k not in d]; assert not miss, f"Missing: {miss}"; assert isinstance(d["network_key"], dict) and "tx_counter" in d["network_key"], "Missing network_key.tx_counter"; print("OK:", d["channel"], d["pan_id"], d["coordinator_ieee"])' <backup.json>
   ```
   Confirm `coordinator_ieee`, `pan_id`, `extended_pan_id`, `channel`, `network_key`, and frame counter (`network_key.tx_counter`) fields are present. *(For full stock-revert bundles containing `thread_dataset.hex`, `coordinator_backup.json`, stock `.gbl` images, and a SHA-256 manifest, use `bash scripts/verify_backups.sh <backup_dir>`.)*

---

## Step 2: Pause Radio Apps on Open-MultiPAN

Free both ZBT-2 USB ports (`-if00` and `-if02`):

- Stop the **OpenThread Border Router** add-on.
- Stop **Zigbee2MQTT** (if used).
- Disable **ZHA** (if used): **Settings → Devices & services → Zigbee Home Automation → ⋮ → Disable**.

---

## Step 3: IEEE Address & Frame-Counter Safety Margin

To achieve zero-re-pair migration **without** triggering AES-CCM\* nonce reuse or anti-replay lockouts on battery-powered devices:

- **Coordinator IEEE (EUI-64):** Always restore/overwrite Stick #2's IEEE address to match `coordinator_ieee` from your backup so existing routers and end devices trust the coordinator immediately.
- **Zigbee NWK/APS Frame Counters:** Outgoing frame counters must advance strictly beyond the highest value transmitted before cutover. `zigbee-host` applies `SNAPSHOT_FC_SAFETY_JUMP = 1024` (`zigbee-host/crates/zigbee-host/src/host/mod.rs:164`) on restore; ZHA and Zigbee2MQTT apply their own forward jumps when restoring a valid backup. **Never** restore an old stale backup from days/weeks earlier if a newer backup is available – stale counters can lock out sleeping devices until they exceed the replay window.
- **Thread Frame Counters:** `otbr-agent` manages its own `kStoreFrameCounterAhead` margin automatically and pushes it via `SPINEL_PROP_RCP_MAC_FRAME_COUNTER` on boot.

---

## Step 4: Restore Zigbee onto Stick #2

Plug Stick #2 into a **USB 2.0 port on a shielded USB 2.0 extension cable** (away from USB 3.0 ports/SSDs). Note its stable `/dev/serial/by-id/...` path (do **not** use `/dev/ttyACM0` or `/dev/ttyUSB0`, which can shift across reboots).

### Option A – Home Assistant ZHA

1. Re-enable ZHA (**Settings → Devices & services → Zigbee Home Automation → ⋮ → Enable**), then go to **Configure → Backup and restore → Migrate adapter → Migrate → Migrate to a new adapter**.
2. Select Stick #2's `/dev/serial/by-id/...` port.
3. Choose **Migrate manually → Upload a manual backup** and select your saved `ZHA backup <timestamp>.json`.
4. Accept **Overwrite adapter IEEE address** when prompted.
5. Wait for ZHA to start cleanly and verify devices begin checking in on the existing channel first.

### Option B – Zigbee2MQTT 2.x

> [!IMPORTANT]
> **Same-stack backup rule:** Zigbee2MQTT's `coordinator_backup.json` restore works directly **same-stack** (`zstack → zstack`, e.g., to a TI CC2652/Z-Stack coordinator). If Stick #2 uses Silicon Labs `ember` (e.g., a second ZBT-2 running stock Zigbee NCP), cross-stack `zstack → ember` requires either migrating via ZHA or re-pairing.

1. Keep Zigbee2MQTT stopped. Confirm `coordinator_backup.json`, `database.db`, and `configuration.yaml` are in your Z2M `data_path`.
2. Update `serial.port` to Stick #2's `/dev/serial/by-id/...` path and confirm `serial.adapter` (`zstack` or `ember`) and `advanced.channel` match the **backed-up** channel *(never change `advanced.channel` on the same boot as restoring `coordinator_backup.json`!)*.
3. Start Zigbee2MQTT and verify routers respond cleanly before changing channels.

---

## Step 5: Revert Stick #1 (ZBT-2) to Stock OpenThread RCP

Follow [REVERT_TO_STOCK.md](REVERT_TO_STOCK.md) to flash official Nabu Casa firmware back onto the ZBT-2:

- Radio (MG24): `zbt2_openthread_rcp_*.gbl`
- USB bridge (ESP32-S3): `zbt2-esp-bridge.*.factory.bin`

Quick CLI path:

```bash
python3 scripts/zbt2_flash.py revert \
  --mg24-gbl zbt2_openthread_rcp_official.gbl \
  --esp32-bin zbt2-esp-bridge.factory.bin
```

Then update the **OpenThread Border Router** add-on serial device path from `/dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<SERIAL>-if00` back to the stock `/dev/serial/by-id/usb-Nabu_Casa_ZBT-2_*` port and start OTBR.

- If Thread does not come up automatically on your saved network, restore the dataset via **Settings → Devices & services → Thread → Configure → ⋮ → Add dataset from TLV** (or `ot-ctl dataset set active <HEX_TLV>`).

---

## Step 6: Move onto Orthogonal Channels

Now that Zigbee and Thread occupy separate physical radios, move one of them onto an orthogonal channel (for example, keep **Thread on Ch 25** and move **Zigbee to Ch 15**, or keep **Zigbee on Ch 15** and move **Thread to Ch 25**):

- Space the two sticks **`0.5–1 m` apart from each other** (and away from USB 3.0 drives / Wi-Fi APs) on shielded USB 2.0 extension cables so their 2.4 GHz receivers do not desensitize each other.
- Follow [CHANNEL_ALIGNMENT.md](CHANNEL_ALIGNMENT.md) Guide A (Thread) or Guide B (Zigbee). If an **Apple HomePod / Apple TV or Google Nest** shares your Thread mesh, do not change their Thread channel – move Zigbee onto an orthogonal channel instead (see [Which One Should I Move?](CHANNEL_ALIGNMENT.md#which-one-should-i-move-which-is-easier)).
- With Zigbee2MQTT, always perform the `advanced.channel` change on a **second restart** *after* Step 4's restore succeeds.
- Wake any sleepy battery Zigbee sensors (especially older Aqara/Xiaomi sensors, IKEA buttons, or Tuya devices) with a short button press, brief battery pull, or in-place re-pair (without deleting the entity) if they haven't checked in after a few hours.

---

## Step 7: Post-Exit Verification Checklist

- [ ] Both sticks are bound via `/dev/serial/by-id/...` paths (no raw `/dev/ttyACM*` references).
- [ ] Both sticks sit on **USB 2.0 ports** with shielded extension cables separated from USB 3.0 drives and Wi-Fi APs (`>= 1.5 m`).
- [ ] Thread is healthy on its target channel:
  ```bash
  docker exec app_core_openthread_border_router ot-ctl channel
  docker exec app_core_openthread_border_router ot-ctl state
  docker exec app_core_openthread_border_router ot-ctl neighbor table
  docker exec app_core_openthread_border_router ot-ctl counters mac
  ```
- [ ] Zigbee is healthy on its orthogonal channel (lights respond promptly, routers online, battery sensors checking in).
- [ ] No old `open-multipan` port references remain in HA integration configs or add-ons.
- [ ] Take a **fresh** Home Assistant + Zigbee + Thread backup capturing the new dual-stick channels and serial paths.
