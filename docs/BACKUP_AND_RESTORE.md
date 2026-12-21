# Back Up and Restore Your Home Assistant Networks

> [!TIP]
> **Starting fresh with no existing Thread or Zigbee devices?** You can skip this page and jump straight to [Step 3 of the Quickstart Guide (Install Firmware)](QUICKSTART_HOME_ASSISTANT.md#step-3--install-firmware-on-your-zbt-2)!

Backing up your existing networks takes about 3 minutes in the Home Assistant UI – no terminal needed – and lets you migrate to Open-MultiPAN or return to stock firmware anytime without re-pairing your devices.

> [!WARNING]
> **4 Quick Gotchas to Avoid**
> - **Save copies off your Home Assistant device:** Store both your `.tar` backup and your **Emergency kit** on another computer or cloud drive.
> - **Match channels *before* taking your final pre-flash backup:** Thread and Zigbee must share one 2.4 GHz channel on a single ZBT-2 – align them first with the [Channel Alignment Guide](CHANNEL_ALIGNMENT.md#which-one-should-i-move-which-is-easier), then return here so your backup captures the final channel.
> - **Never run ZHA and Zigbee2MQTT at the same time** on one stick – they will fight over the same USB port.
> - **Unplug your old Zigbee stick after migrating:** Never leave two Zigbee sticks (coordinators) plugged in with the same network keys.

---

## Step 1 – Take a Full Home Assistant Backup (2 Minutes)

Start with a standard Home Assistant backup so your dashboards, automations, Thread credentials, and device databases are all safely captured in one place:

1. In Home Assistant, go to **Settings → System → Backups → Backup now → Manual backup**.
2. Make sure **Home Assistant Core** and your **Thread / Zigbee add-ons** (OpenThread Border Router, Zigbee2MQTT, etc.) are included, then create the backup.
3. Once it finishes, go to **My backups → Show all backups**, open the new backup, select **⋮ → Download backup**, and save the `.tar` file somewhere **off** your Home Assistant machine – such as your laptop, a USB drive, or cloud storage.
4. Go to **Backup settings → Download emergency kit** and save that file alongside your backup.

> [!IMPORTANT]
> Home Assistant encrypts backups by default. Keep your **Emergency kit** in a safe place – you will need its encryption key if you ever restore that `.tar` file.

---

## Step 2 – Back Up Thread (1 Minute – No Terminal Needed)

*(Skip if you don't have Thread devices yet.)*

Good news first: your Connect ZBT-2 does **not** store your Thread network on the stick itself. Your full Home Assistant backup from Step 1 already saves your Thread credentials and OpenThread Border Router (OTBR) data.

For an extra standalone copy you can paste back in seconds if needed:

1. Go to **Settings → Devices & services → Thread → Configure**.
2. Click the **ⓘ** icon next to your **Preferred network**.
3. Note down your **Channel** number (for example, `15` or `25`).
4. Copy the **Active Dataset TLVs** string into a safe note or password manager.

> [!NOTE]
> **Using an Apple HomePod or Google Nest?** If it already shares your Thread mesh, your Thread devices will stay online through that border router while your ZBT-2 is offline. Just make sure you **do not change the Thread channel**.

<details>
<summary>Optional: Export Thread dataset via terminal or file copy</summary>

- **File copy (Samba / SSH):** Copy `/config/.storage/thread.datasets` from your Home Assistant config folder.
- **Raw Active Dataset hex via SSH** (requires the **Advanced SSH & Web Terminal** add-on with **Protection Mode** turned off):

  ```bash
  docker exec app_core_openthread_border_router ot-ctl dataset active -x | tr -d '\r' | sed -n '1p' > thread_dataset.hex
  ```

  *(On older Home Assistant OS installs, the container name is `addon_core_openthread_border_router` instead of `app_core_openthread_border_router`.)*

</details>

---

## Step 3 – Back Up Zigbee (Pick the App You Use)

*(Skip if you don't have Zigbee devices yet.)* Only follow the option for the Zigbee app you actually run today.

### Option A – Home Assistant ZHA (Zigbee Home Automation)

1. Go to **Settings → Devices & services → Zigbee Home Automation → Configure → Backup and restore → Download backup → Download**.
   *(In older Home Assistant versions, **Download backup** is directly under **Configure → Network Settings**.)*
2. Save the downloaded `ZHA backup <timestamp>.json` file on your computer.
3. Your ZHA device database (`/config/zigbee.db`) is already included in your Step 1 full Home Assistant backup.

> [!WARNING]
> Check the downloaded filename. If it starts with `Incomplete ZHA backup`, your Zigbee stick (coordinator) did not finish exporting its network keys and that file **cannot** be restored – wait a moment and download it again while ZHA is healthy.

### Option B – Zigbee2MQTT

1. **Easiest (Web UI):** Open **Zigbee2MQTT → Settings → Tools → Request Z2M backup**, then click **Download Z2M backup** once it finishes.
2. This triggers a fresh radio backup and downloads a `.zip` archive containing `coordinator_backup.json`, `database.db`, and `configuration.yaml`. Save it on your computer.

<details>
<summary>Manual file copy (SSH / Samba / Docker)</summary>

1. **Stop** Zigbee2MQTT cleanly first so it flushes fresh frame counters to `coordinator_backup.json`.
2. Copy `coordinator_backup.json`, `database.db`, and `configuration.yaml` from the folder configured in **Add-on → Configuration → `data_path`**:
   - Modern Home Assistant OS (Zigbee2MQTT 2.x): `/addon_configs/45df7312_zigbee2mqtt/`
   - Legacy Home Assistant OS: `/config/zigbee2mqtt/`
   - Standalone Docker: your mounted `<data>/` directory

</details>

---

## How to Restore Later (Migrating or Reverting to Stock)

Whether you are moving your existing network onto Open-MultiPAN or returning to stock firmware, you can bring everything back without re-pairing:

### Restoring Zigbee in ZHA

1. Go to **Settings → Devices & services → Zigbee Home Automation → Configure → Backup and restore → Migrate adapter → Migrate → Migrate to a new adapter** *(called **Migrate Radio** on older Home Assistant versions)* and select your stick's USB port.
2. Choose **Migrate manually → Upload a manual backup** and select your saved `ZHA backup <timestamp>.json` file *(alternatively, **Migrate automatically** restores ZHA's latest auto-backup from `zigbee.db`)*.
3. If prompted, accept **Overwrite adapter IEEE address** so existing devices recognize the stick immediately.
4. **Switching from Zigbee2MQTT to ZHA?** During ZHA setup, choose **Set up manually**, then pick **Keep adapter network settings** if Zigbee2MQTT was already running on Open-MultiPAN, or **Upload a manual backup** with Zigbee2MQTT's `coordinator_backup.json` if moving from stock ZBT-2 (`ember`) to Open-MultiPAN (`znp`).

### Restoring Zigbee in Zigbee2MQTT

1. **Stop** Zigbee2MQTT.
2. **Unzip** your downloaded `.zip` archive first, then copy `coordinator_backup.json`, `database.db`, and `configuration.yaml` into Zigbee2MQTT's data folder (reachable via the Samba share, File Editor, or Studio Code Server add-on – check **Add-on → Configuration → `data_path`** if unsure).
3. Update `serial:` with your stick's current USB port **and** `adapter` (`zstack` for Open-MultiPAN, `ember` for stock ZBT-2 – set these in the Home Assistant OS **Add-on → Configuration** tab if using the add-on), and confirm `channel` matches your network.
4. **Start** Zigbee2MQTT – your devices will check back in automatically without re-pairing.

> [!NOTE]
> Zigbee2MQTT's `coordinator_backup.json` restore is same-stack only (`zstack → zstack` or `ember → ember`); moving cross-stack (`ember ↔ zstack`) requires re-pairing or migrating via ZHA. Legacy Aqara/Xiaomi battery sensors pinned directly to coordinator `0x0000` may also need a quick in-place re-pair after migrating coordinators.

### Restoring Thread

In almost all cases, **Thread restores automatically** when you re-enable the OpenThread Border Router add-on – Home Assistant still holds your credentials.

If you ever need to re-import your saved Thread dataset manually:

1. Go to **Settings → Devices & services → Thread → Configure → ⋮ → Add dataset from TLV**.
2. Paste your saved **Active Dataset TLVs** string and set it as your **Preferred network**.

<details>
<summary>Optional: Restore Thread dataset via command line (<code>ot-ctl</code>)</summary>

From Home Assistant SSH (with Protection Mode turned off):

```bash
docker exec app_core_openthread_border_router ot-ctl dataset set active <HEX_TLV>
docker exec app_core_openthread_border_router ot-ctl ifconfig up
docker exec app_core_openthread_border_router ot-ctl thread start
```

*(Replace `app_core_openthread_border_router` with `addon_core_openthread_border_router` on older HAOS installs.)*

</details>

---

<details>
<summary>Optional: Verify a backup folder with <code>scripts/verify_backups.sh</code></summary>

If you prefer a command-line pre-flash check (useful when saving raw files for a canary install or scripted workflow), place all three artifacts in one folder and run [`scripts/verify_backups.sh`](../scripts/verify_backups.sh):

```bash
bash scripts/verify_backups.sh <backup_dir>
```

The script verifies all three files together and exits `0` only when every check passes:

1. `thread_dataset.hex` – non-empty, valid even-length hex Active Operational Dataset TLV (`>= 16` bytes).
2. `coordinator_backup.json` – non-empty, valid JSON object *(ZHA users: rename or copy your downloaded `ZHA backup <timestamp>.json` to `coordinator_backup.json`)*.
3. Stock `.gbl` firmware image(s) verified against a SHA-256 manifest (`SHA256SUMS.txt`, `SHA256SUMS`, `sha256sums.txt`, `firmware.sha256`, `*.sha256`, or `*.sha256sum`).

</details>

---

## Next Steps

- Ready to install Open-MultiPAN? Continue to [Step 3 of the Quickstart Guide (Install Firmware)](QUICKSTART_HOME_ASSISTANT.md#step-3--install-firmware-on-your-zbt-2).
- Need to switch your Connect ZBT-2 back to official Nabu Casa firmware? Continue to [Step 1 of the Revert to Stock Guide](REVERT_TO_STOCK.md#step-1-pause-your-home-assistant-radio-apps).
