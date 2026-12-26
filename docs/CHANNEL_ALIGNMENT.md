# Aligning Thread and Zigbee Channels

Open-MultiPAN is **completely channel-agnostic across all IEEE 802.15.4 channels (`11..=26`)**. You can pick **any** channel that fits your Wi-Fi and existing hubs (e.g., Ch 12, 15, 20, 25) — the only requirement is that Thread (Matter) and Zigbee share that same channel on your Connect ZBT-2's single 2.4 GHz radio. The good news is that moving one of them usually takes just a few minutes in the Home Assistant UI, with no need to re-pair your smart home from scratch.

> [!NOTE]
> **Already on the same channel?** Check before moving anything:
> - **Thread:** **Settings → Devices & services → Thread → Configure** → click **ⓘ** next to your preferred network and note the **Channel**.
> - **ZHA:** **Settings → Devices & services → Zigbee Home Automation → Configure → Network information** → note the **Channel**.
> - **Zigbee2MQTT:** **Zigbee2MQTT → Settings → Settings → Advanced → Zigbee channel**.
> - **CLI helpers (already on Open-MultiPAN):** `python3 scripts/zbt2_channel.py status --port <IF00_PORT>` prints the active channel plus each protocol's requested channel, and `python3 scripts/zbt2_enter_bootloader.py --port <IF00_PORT> --mode telem` prints live MG24 radio telemetry (see [CLI Helper & Bridge Diagnostics](#cli-helper--bridge-diagnostics); stop OTBR briefly first because closing `-if00` after `>= 250 ms` drops DTR and triggers Thread `RESET_STACK`).
>
> If both networks already match (and aren't on Channel `26`), continue to [Step 1 of the Backup & Restore Guide](BACKUP_AND_RESTORE.md#step-1--take-a-full-home-assistant-backup-2-minutes).

> [!TIP]
> **Zero-Downtime Two-Party Coordinated Channel Consensus:** On current Open-MultiPAN firmware, **you do not need to disable or stop the sibling integration** when moving both Thread and Zigbee to a new channel (`11..=26`). The radio tracks each protocol's requested channel independently (`PhyChan` per IID) and holds the current home channel safely until **both** Thread and Zigbee request the same target channel (`both_agree`) — then switches seamlessly when the radio is idle (deferred via `pending_channel_switch`). See [Coordinated Dual-Mesh Timing](#coordinated-dual-mesh-timing-moving-thread-and-zigbee-together) for exact timing. If you only want to move one side unilaterally while older pre-consensus firmware is installed, stop the sibling first as noted in Guides A and B.

---

## Why Channel Migration Is Not Just Changing a Variable

Moving a live smart-home mesh to a new IEEE 802.15.4 channel is **not** as simple as changing a single channel variable on the Connect ZBT-2. Dozens of already-paired routers and battery sensors are still listening on the **old** channel. If the coordinator alone jumps to a new channel, every device in your house goes silent on the old one. Both Thread and Zigbee therefore use **in-band announcement protocols** on the old channel before switching.

### How Each Protocol Coordinates a Move

| Protocol | Wire Mechanism | Countdown / Delay | How the Switch Happens |
| :--- | :--- | :--- | :--- |
| **Thread (Matter)** | **Pending Operational Dataset** (standard Thread 1.1+ mechanism) | **`300000` ms (5 min)** in the HA UI / recommended for sleepy meshes; **`60000` ms (1 min)** for small, quiet meshes | You bump `activetimestamp` and `pendingtimestamp` strictly above the current active values, set the target `channel` (`11..=26`), and set `delay`. During the countdown, the Thread Leader disseminates the dataset across all plugged-in routers (FTDs) and polling sleepy children (SEDs/SSEDs) on the *old* channel, and the whole mesh switches simultaneously at `T = 0`. |
| **Zigbee (ZHA / Z2M)** | **ZDO `Mgmt_NWK_Update_req`** (`scanDuration = 0xFE`, `nwkUpdateId + 1`, radius-30 broadcast on the *old* channel) | **`NWK_CHANNEL_SWITCH_DELAY_US = 9 s`** (`9_000_000 µs`) in `open-znp` (`zigbee-ncp`) | ZHA (**Settings → Devices & services → Zigbee Home Automation → Configure → Network information → pencil icon next to Channel**) or Zigbee2MQTT broadcasts the update on the old channel. `open-znp` holds the coordinator on the old channel for **9 seconds** so mains-powered routers receive the broadcast before emitting `PhyChan(NEW_CH)` (retrying every `2 s` for up to `60 s`, i.e., 30 attempts). |

### What Happens to Your Devices

- **Mains-powered routers (Zigbee & Thread):** Always-on bulbs, smart plugs, wired switches, and thermostats receive the announcement on the old channel and **follow automatically** — typically instantaneously at `T = 0` for Thread and within 1–2 minutes for Zigbee.
- **Battery-powered sleepy devices (Zigbee SEDs):** Because `open-znp` sets `MAX_END_DEVICE_CHILDREN = 0` (steering `end_device_capacity = false` in coordinator beacons on routed meshes), Zigbee SEDs are parented to **mains-powered routers — not coordinator `0x0000`**. They often sleep right through the 9-second `Mgmt_NWK_Update_req` broadcast, lose their parent once the routers hop to the new channel, and must scan and rejoin on the new channel. **Note:** Sleepy battery sensors often stay **online/green in Home Assistant for hours** after missing a channel switch before flipping unavailable (until their check-in timeout expires).
  - **Sticky sensors (Aqara/Xiaomi, IKEA RODRET/buttons, Tuya):** Many of these devices fail to automatically scan across channels after losing their parent. Use the recovery ladder below in order:
    1. **Short-press the wake/pair button** *(do **NOT** long-press, which can trigger a factory reset or pairing mode)* to force an immediate check-in/re-poll.
    2. **Briefly pull and reinsert the battery** to trigger a fresh parent scan.
    3. **In-place re-pair:** Enable **Permit join** in ZHA or Zigbee2MQTT, put the device into pairing mode (e.g., IKEA RODRET **4× press** or Aqara/Tuya **~5 s hold**), and re-join it ***without deleting it*** first. Home Assistant keeps all existing entity IDs, dashboards, history, and automations intact. *(Note: re-pairing IKEA buttons can clear direct Zigbee bindings, so re-bind if used.)*
  - **Legacy Aqara/Xiaomi `0x0000` parent-pinning note:** Older Aqara sensors (such as `MCCGQ11LM`, `WSDCGQ11LM`, and `RTCGQ11LM`) do not implement standard Zigbee NWK Rejoin properly and can remain pinned to coordinator `0x0000` (or an offline parent). On `open-znp` (`MAX_END_DEVICE_CHILDREN = 0`), re-pairing them in place through a nearby always-on mains router moves them cleanly onto a router parent that survives restarts and channel moves.
- **Battery-powered Thread SEDs/SSEDs:** Usually catch the **5-minute (`300000` ms) Pending Operational Dataset** during their normal polling interval and hop together with their parent router at `T = 0`. If a deeply sleeping device misses the countdown and remains offline after a few minutes, wake it (button press) or briefly power-cycle it to trigger an MLE rejoin on the new channel.

---

## Which One Should I Move? (Which Is Easier?)

If you aren't sure whether to move Thread or Zigbee, start with the table below. Moving a Home Assistant-owned Thread network is by far the smoothest option, while moving Zigbee is the right choice whenever an Apple or Google hub shares your Thread mesh.

| Your Situation | Best Choice | Effort & What to Expect |
| :--- | :--- | :--- |
| **Home Assistant owns your Thread network** (no Apple HomePod / Apple TV / Google Nest on it) **+ existing Zigbee** | **Move Thread (Easiest!)** | **1 click + 5-minute countdown.** Thread coordinates the switch automatically across all routers, with zero Zigbee re-pairing. |
| **Apple HomePod / Apple TV / Google Nest shares your Thread network**, **OR** your Zigbee network is **fresh / small** | **Move Zigbee** | **A few minutes.** Never fight Apple or Google over the Thread channel (they can override it or split your mesh). Both ZHA and Zigbee2MQTT 2.x support live channel changes, though a few battery sensors may need a quick button press. |
| **Huge existing Zigbee mesh** full of battery sensors **+ Apple / Google Thread** locked on a different channel | **Move Zigbee to Thread's channel** | Usually 10–15 minutes. Plugged-in routers follow the live channel change automatically; a few sleepy battery sensors may need a button press or in-place re-pair (see Guide B). *(Optional: only use two separate sticks if you strictly require separate channels simultaneously.)* |

**Why is moving Thread usually easier?** Thread has a built-in scheduled channel-change countdown that announces the new channel to every router in advance and switches the whole mesh together on a synchronized timer. Zigbee's live channel change sends a brief broadcast that plugged-in routers follow quickly, but sleepy battery sensors (like older Aqara sensors or IKEA buttons) can sleep right through it and need a quick nudge or an in-place re-pair.

---

## Picking a Clean Channel (Wi-Fi Overlap)

Open-MultiPAN supports **every** IEEE 802.15.4 channel from **`11` through `26`** (it is not locked to Ch 15 or Ch 25). Because Thread and Zigbee share the 2.4 GHz band with Wi-Fi, if you have a choice, pick a channel that sits cleanly between standard 20 MHz Wi-Fi channels (**1, 6, and 11**):

| Zigbee / Thread Channel | 2.4 GHz Wi-Fi Overlap (20 MHz) | Recommendation |
| :--- | :--- | :--- |
| **15** | Sits neatly between Wi-Fi Ch 1 and Ch 6 | **Great choice** – widely supported and low interference |
| **20** | Sits neatly between Wi-Fi Ch 6 and Ch 11 | **Great choice** – balanced gap between busy Wi-Fi channels |
| **25** | Sits above Wi-Fi Ch 11 | **Great choice** – very quiet if Ch 11 isn't overly crowded |
| **26** | Above Wi-Fi Ch 11 | **Avoid** – firmware clamps TX power to **`0 dBm`** (`RAIL_HAL_CH26_MAX_TX_POWER_DBM = 0` in `firmware/efr32mg24-rail-shim/src/rail_hal_shim.c`) for FCC band-edge limits; shorter range and unsupported by some older Zigbee devices |

> [!NOTE]
> **Channel 26 TX power clamp (`0 dBm`):** If you do migrate to Channel 26, `zigbee-ncp` avoids prematurely throttling the sibling Thread stack while waiting for consensus — it retries only `PhyChan(26)` until the MG24 switches atomically inside `apply_home_channel_switch(26)`. Even so, prefer **Channel 15, 20, or 25** unless you specifically must use Channel 26.

> [!TIP]
> **Lock your router's 2.4 GHz Wi-Fi channel width to 20 MHz (not 40 MHz).** A 40 MHz Wi-Fi channel spans almost half the 2.4 GHz band and leaves very little room for Thread and Zigbee to breathe.

---

## Coordinated Dual-Mesh Timing (Moving Thread and Zigbee Together)

When moving **both** Thread and Zigbee on the same ZBT-2 from `OLD_CH` to **any** `NEW_CH` (`11..=26`), start **Thread FIRST** and trigger **Zigbee at `T = delay - 10 s`**:

- For a **5-minute (`300000` ms) Thread delay** (HA UI default / recommended for sleepy meshes): trigger Zigbee at **`T = 4:50`** *(for **Zigbee2MQTT**, start the restart earlier — around **`T = 4:30`–`4:35`** — because Z2M startup often takes **15–30 s**, or pause Zigbee briefly first)*.
- For a **1-minute (`60000` ms) Thread delay** (small, quiet meshes with no sleepy devices): trigger Zigbee at **`T = 0:50`**.

> [!TIP]
> **Timing tolerance & OTA safety:** For ZHA, triggering anywhere between **`T = 4:45` and `T = 4:55`** is fine; even arriving slightly late (e.g., **`T = 5:05`**) still converges cleanly within **~15 s** because MG24 holds the old channel until both agree. **Pause any active Zigbee OTA firmware updates** before starting a channel migration.

| Elapsed Time (`delay = 300 s`) | Elapsed Time (`delay = 60 s`) | What Happens | Active Radio Channel |
| :--- | :--- | :--- | :--- |
| **`T = 0:00`** | **`T = 0:00`** | Commit Thread **Pending Operational Dataset** for `NEW_CH`. Thread Leader disseminates the dataset to FTDs and polling SEDs/SSEDs on `OLD_CH`. | `OLD_CH` |
| **`T = 4:50`** (`delay - 10 s`) | **`T = 0:50`** (`delay - 10 s`) | Trigger Zigbee channel change to `NEW_CH` (ZHA or Z2M). Zigbee broadcasts `Mgmt_NWK_Update_req` (`scanDuration = 0xFE`, `nwkUpdateId + 1`, radius 30) on `OLD_CH` and starts the **`9 s`** `NWK_CHANNEL_SWITCH_DELAY_US` wait. | `OLD_CH` |
| **`T = 4:59`** (`delay - 1 s`) | **`T = 0:59`** (`delay - 1 s`) | Zigbee's `9 s` wait expires; `zigbee-ncp` emits `PhyChan(NEW_CH)` (and retries every **`2 s`** for up to **`60 s`** — 30 attempts). MG24 records `req_zigbee = NEW_CH` and holds `OLD_CH` until Thread agrees. | `OLD_CH` (holding) |
| **`T = 5:00`** (`delay`, countdown `T = 0`) | **`T = 1:00`** (`delay`, countdown `T = 0`) | Thread's countdown expires and OTBR emits `PhyChan(NEW_CH)`. MG24 sees **`both_agree`** (`req_thread == req_zigbee == NEW_CH`) and switches atomically to `NEW_CH` (typically within **~1 s** once idle, via `pending_channel_switch`). | **`NEW_CH`** (atomic) |

```text
OLD_CH ──[Thread Pending Dataset countdown = delay]───────────────────┐
                                   Zigbee Mgmt_NWK_Update (9 s) ──┐   ▼
                                   T = delay - 10 s     PhyChan ──┴─► T = delay: both_agree → atomic switch to NEW_CH (~1 s)
```

### Why You Must NOT Run Zigbee First on a 5-Minute Thread Timer

If you trigger Zigbee's channel change first and then wait for a 5-minute (`300000` ms) Thread Pending Operational Dataset countdown:

1. **Zigbee routers hop to `NEW_CH` at `T + 9 s`**, while the MG24 must keep the ZBT-2 radio parked on `OLD_CH` waiting for Thread.
2. **Your entire Zigbee mesh is cut off from coordinator `0x0000` for ~4 minutes 50 seconds** during the wait.
3. **`zigbee-ncp`'s `PhyChan` retry window is capped at `60 s`** (30 attempts × `2 s`). On a 5-minute countdown, `zigbee-ncp` stops active retries long before Thread finishes its timer — **MG24 still retains `req_zigbee = NEW_CH`** (so it will switch once Thread agrees), but your Zigbee mesh remains split-brain off the old channel during the entire wait until Thread catches up.

Starting **Thread first** and firing **Zigbee at `T = delay - 10 s`** keeps both meshes fully reachable on `OLD_CH` right up to the final second, then lands both `PhyChan(NEW_CH)` requests within ~1 second of each other so MG24 flips atomically with minimal disruption.

> [!NOTE]
> **Using an external Apple HomePod / Apple TV / Google Nest Hub?** You do **not** run a Pending Operational Dataset against those hubs — see the warning in [Guide A](#guide-a--moving-thread-matter-to-a-new-channel). Adopt their dataset (so `req_thread` equals their channel) and move Zigbee to match it.

---

## Guide A – Moving Thread (Matter) to a New Channel

*Choose this guide when Home Assistant owns your Thread network and you want to move Thread to match your existing Zigbee channel.*

> [!WARNING]
> **Why you cannot override an Apple HomePod Mini, Apple TV, or Google Nest Hub with a Pending Dataset:** External border routers manage their own Thread operational dataset and typically hold/re-assert their chosen channel (with a newer timestamp or competing fabric state). Trying to force them onto a different channel with `ot-ctl dataset commit pending` will either be **overridden** back to their original channel or **split your Thread mesh into two disconnected islands**. Always adopt *their* Thread channel and use **[Guide B](#guide-b--moving-zigbee-to-a-new-channel)** to move Zigbee to match it.
>
> **How to adopt an Apple Thread dataset in Home Assistant:** Open the **iOS Home Assistant Companion App → Settings → Companion App → Debugging → Thread → Send Credentials to Home Assistant**, then in HA go to **Settings → Devices & services → Thread** and click **Make Preferred Network** on the Apple network.
>
> **CRITICAL WARNING — Existing HA Thread devices do NOT auto-migrate:** Adopting an external Apple or Google Thread network (different PAN ID / Extended PAN ID / network key) does **not** migrate existing Home Assistant-commissioned Thread devices. Those devices remain stranded on your old HA Thread fabric until you **factory-reset and re-commission** them onto the unified Apple/Google fabric.

### Move Thread in the Home Assistant UI

*On current Open-MultiPAN firmware with two-party channel consensus, you can leave ZHA or Zigbee2MQTT running and move both protocols to the target channel — the MG24 switches seamlessly once both request the same channel. (On older pre-consensus firmware, disable ZHA or stop Zigbee2MQTT first so the stick unlocks the channel, then re-enable it afterward.)*

1. In Home Assistant, go to **Settings → Devices & services → Thread → Configure**.
2. Find your **OpenThread Border Router** under your preferred network and click the **`⋮`** menu next to it.
3. Select **Change channel**, pick your target channel (matching your Zigbee channel), and confirm.
4. **At `T = 4:50` (10 s before Thread's 5-minute countdown expires), trigger [Guide B](#guide-b--moving-zigbee-to-a-new-channel) (Zigbee channel change)** so both protocols hit two-party consensus together instead of leaving MG24 held on the old channel! *(If using **Zigbee2MQTT**, start the restart around **`T = 4:30`–`4:35`** since Z2M startup often takes 15–30 s.)*
5. Wait for the automatic **5-minute** channel-switch countdown to finish.
6. Refresh the page afterward to confirm the network now shows the new channel.

### What Happens to Your Matter-over-Thread Devices

- **Plugged-in devices** (smart plugs, bulbs, switches, thermostats) receive the countdown ahead of time and switch to the new channel together cleanly.
- **Battery-powered devices** switch automatically on their next scheduled check-in. Occasionally, a deeply sleeping battery sensor may miss the 5-minute window; if one stays unavailable after a few minutes, press its button or briefly power-cycle it so it rejoins on the new channel.

<details>
<summary>Optional: Change Thread channel via command line (<code>ot-ctl</code>)</summary>

If you prefer the terminal (requires the **Advanced SSH & Web Terminal** add-on with **Protection Mode** disabled), you can schedule a Pending Operational Dataset change directly. First inspect the current **`Active Timestamp`** (and any prior pending timestamp):

```bash
docker exec app_core_openthread_border_router ot-ctl dataset active
```

Replace `<CH>` with your target channel (for example, `15`) and `<NEW_TS>` with an integer strictly higher than the current `Active Timestamp` (and strictly higher than any prior `pendingtimestamp`):

```bash
docker exec app_core_openthread_border_router ot-ctl dataset init active
docker exec app_core_openthread_border_router ot-ctl dataset channel <CH>
docker exec app_core_openthread_border_router ot-ctl dataset activetimestamp <NEW_TS>
docker exec app_core_openthread_border_router ot-ctl dataset pendingtimestamp <NEW_TS>
docker exec app_core_openthread_border_router ot-ctl dataset delay 300000
docker exec app_core_openthread_border_router ot-ctl dataset commit pending
```

*(`300000` ms = 5 min is the recommended default; use `60000` ms only for small, quiet meshes with no sleepy devices. On older Home Assistant OS installs, the container name is `addon_core_openthread_border_router` instead of `app_core_openthread_border_router`.)*

If Zigbee is also running on Open-MultiPAN, trigger **[Guide B](#guide-b--moving-zigbee-to-a-new-channel)** at **`T = 4:50`** (or **`T = 0:50`** for `delay 60000`; earlier for Z2M's 15–30 s startup). After the countdown finishes (~5–6 minutes for `300000`, or ~60–90 seconds for `60000`), verify the move with:

```bash
docker exec app_core_openthread_border_router ot-ctl channel
docker exec app_core_openthread_border_router ot-ctl neighbor table
```

</details>

---

## Guide B – Moving Zigbee to a New Channel

*Choose this guide when Apple or Google shares your Thread network, or when your Zigbee mesh is new or small.*

> [!IMPORTANT]
> If you haven't backed up Zigbee yet, follow [Step 3 of the Backup & Restore Guide](BACKUP_AND_RESTORE.md#step-3--back-up-zigbee-pick-the-app-you-use) as a safety net, then return here to change the channel. (After the channel move finishes, take a fresh backup so it records your new channel.)

### Option 1 – Home Assistant ZHA

1. **Already running Open-MultiPAN?** On current firmware with two-party channel consensus, you can leave **OpenThread Border Router** running if it has already requested the same target channel (MG24 switches seamlessly once both agree). On older pre-consensus firmware, stop the **OpenThread Border Router** add-on first so the radio unlocks the channel for ZHA.
2. In Home Assistant, go to **Settings → Devices & services → Zigbee Home Automation → Configure → Network information → click the pencil icon next to Channel (Change channel)** *(older HA: **Network Settings**)*.
3. Pick the **exact channel number** that matches your Thread network. **Do not pick Smart** – ZHA's Smart option picks its own channel by scanning for a quiet channel, which may not match Thread.
4. If you previously pinned `channel:` or `channels:` under `zha.zigpy_config.network` in `/config/configuration.yaml`, update those numbers to match the new channel as well and perform a **full Home Assistant restart** (not just a ZHA integration reload) so YAML changes apply *(most users can skip this)*.
5. Once both sides agree on the new channel, confirm with `python3 scripts/zbt2_channel.py status --port <IF00_PORT>` (stopping **OpenThread Border Router** briefly first if running, since closing `-if00` after `>= 250 ms` drops DTR and triggers Thread `RESET_STACK`; restart OTBR afterward).

### Option 2 – Zigbee2MQTT 2.x

*On current Open-MultiPAN firmware with two-party channel consensus, you can leave **OpenThread Border Router** running while moving both sides to the same target channel. On older pre-consensus firmware, stop **OpenThread Border Router** first and restart it after Zigbee2MQTT finishes moving.*

1. Open **Zigbee2MQTT → Settings → Settings → Advanced → Zigbee channel** (or edit `advanced.channel` in Zigbee2MQTT's `configuration.yaml` — on HA OS Zigbee2MQTT 2.x, the data path is **`/addon_configs/45df7312_zigbee2mqtt/`** vs legacy **`/config/zigbee2mqtt/`**).
2. Enter the exact channel number matching your Thread network and click **Submit / Save**.
3. **Restart Zigbee2MQTT.** Startup often takes **15–30 s** before Z2M broadcasts the live channel change to your mesh (so during a coordinated 5-minute Thread move, trigger Z2M around **`T = 4:30`–`4:35`** instead of `T = 4:50`, or pause Zigbee briefly).

> [!CAUTION]
> **Three Zigbee2MQTT traps to avoid:**
> 1. **Never change `advanced.channel` on the same boot as restoring your backup (`coordinator_backup.json`) onto a fresh stick.** Zigbee2MQTT will detect a channel mismatch and wipe your device database (`database.db`). Either change the channel *before* migrating to the new stick, or restore on the old channel first and change `advanced.channel` on a second restart.
> 2. **Always back up `database.db`, `configuration.yaml`, and `coordinator_backup.json` first — and preserve `network_key`.** Do **not** delete `coordinator_backup.json` on Zigbee2MQTT 2.x (that is outdated Zigbee2MQTT 1.x advice and forces you to re-pair every device).
> 3. **Do not leave a stale `advanced.channel:` pinned across restarts.** After any channel move (via Z2M UI, backup restore, or another coordinator), verify `advanced.channel` in `configuration.yaml` matches your active target channel so a future restart does not silently mismatch or trigger an unintended channel move.

### What to Expect After Moving Zigbee (Waking Up Battery Sensors)

- **Plugged-in routers** (bulbs, smart plugs, wired switches, wired thermostats) typically follow the `Mgmt_NWK_Update_req` broadcast within **1–2 minutes**.
- **Battery-powered sleepy sensors** (especially **sticky Aqara/Xiaomi sensors, IKEA RODRET/buttons, and Tuya sensors**) often sleep right through the **9-second** (`NWK_CHANNEL_SWITCH_DELAY_US = 9 s`) coordinator wait and may fail to scan onto the new channel automatically (because `MAX_END_DEVICE_CHILDREN = 0`, they are parented to routers rather than `0x0000`). **They can also stay online/green in Home Assistant for hours** before flipping unavailable — check their last-seen timestamps rather than assuming all sensors survived immediately.
  - **Step 1:** **Short-press the pairing/wake button** *(do **NOT** long-press!)* to wake the sensor and trigger an immediate poll/rejoin.
  - **Step 2:** **Pull and reinsert the battery** briefly to force a fresh channel/parent scan.
  - **Step 3:** **In-place re-pair:** Put ZHA or Zigbee2MQTT into **Permit join**, put the device into pairing mode (e.g., IKEA RODRET **4× press** or Aqara/Tuya **~5 s hold**), and re-join it ***without deleting it***. This reconnects it on the new channel (and moves any legacy Aqara sensor off `0x0000` onto a mains router) while keeping all Home Assistant entity IDs, dashboards, and automations intact. *(Note: re-pairing IKEA buttons can clear direct Zigbee bindings.)*

---

## Example Walkthrough: Aligning Both Protocols (e.g., Apple HomePod Mini on Channel 25)

The steps below work for **any** target channel `11..=26` — just replace `25` with the channel you want to use. **Channel 25** is shown below as *one common example* (Apple HomePod Mini / Apple TV border routers often operate there, and Apple/Google Thread channels should not be overridden with a Pending Dataset). With two-party channel consensus, you can align your ZBT-2 from **Channel 15 → Channel 25** (or any other pair of channels in `11..=26`) without disabling either integration:

1. **Check Wi-Fi overlap first.** Channel 25 sits above 20 MHz Wi-Fi Ch 11. Move nearby 2.4 GHz APs to **Ch 1 or Ch 6 (20 MHz width)** if possible so Ch 25 stays quiet.
2. **Inspect current state** (stop OTBR briefly first; closing `-if00` after `>= 250 ms` drops DTR and triggers Thread `RESET_STACK`, which clears `req_thread` to `0` / `flags=0x02`):
   ```bash
   python3 scripts/zbt2_channel.py status --port <IF00_PORT>
   ```
   Example before moving (typical post-stop output after OTBR closed and dropped DTR):
   ```text
   ZBT-2 Home Channel Status (<IF00_PORT>):
     active_ch     : 15 (2425 MHz)
     req_thread    : none (0)  [active=False]
     req_zigbee    : 15  [active=True]
     sibling_active: False
     pending_switch: False  (flags=0x02)
     consensus     : Single-stack mode (Zigbee active on Ch 15; Thread inactive).
   ```
   *(If OTBR closed without a DTR drop, you will see `req_thread : 15  [active=True]`, `sibling_active: True`, and `flags=0x03` instead.)*
3. **Request Channel 25 on Thread** (adopt the Apple Ch 25 dataset via the iOS HA Companion App → *Settings → Companion App → Debugging → Thread → Send Credentials to Home Assistant* → HA *Settings → Devices & services → Thread → Make Preferred Network*, or confirm OTBR already reports Ch 25).
   - **Important:** Adopting Apple's Ch 25 network does **not** migrate existing HA-commissioned Thread devices (they must be factory-reset and re-commissioned onto the Apple fabric).
   - Open-MultiPAN records `req_thread=25` while keeping `active_ch=15`. **Zigbee stays uninterrupted on Ch 15** during this gap, while **OTBR cannot talk to the Apple Ch 25 fabric until Zigbee also agrees to Ch 25**.
4. **Move Zigbee to Channel 25** using [Guide B](#guide-b--moving-zigbee-to-a-new-channel) (ZHA: pick `25`, **not** Smart; Zigbee2MQTT: set `advanced.channel: 25` and restart).
   - As soon as Zigbee requests `25` (`req_zigbee=25`), both IIDs agree (`req_thread=25`, `req_zigbee=25`). MG24 waits for radio idle and switches `active_ch` atomically to **`25`**, bringing OTBR onto the Apple Ch 25 fabric alongside Zigbee.
5. **Verify the switch & health** (stop OTBR briefly if running `status` on `-if00`, then restart it):
   ```bash
   python3 scripts/zbt2_channel.py status --port <IF00_PORT>
   ```
   Example after moving (typical post-stop output after OTBR closed and dropped DTR):
   ```text
   ZBT-2 Home Channel Status (<IF00_PORT>):
     active_ch     : 25 (2475 MHz)
     req_thread    : none (0)  [active=False]
     req_zigbee    : 25  [active=True]
     sibling_active: False
     pending_switch: False  (flags=0x02)
     consensus     : Single-stack mode (Zigbee active on Ch 25; Thread inactive).
   ```
   *(Again, `flags=0x03` with `req_thread : 25  [active=True]` appears only if OTBR closed without a DTR drop.)*
   Restart OTBR, check that `ot-ctl neighbor table` stays populated, and wake any sleepy battery Zigbee sensors that missed the broadcast (see [What to Expect After Moving Zigbee](#what-to-expect-after-moving-zigbee-waking-up-battery-sensors)).
6. *(Optional)* **Prefer separate channels instead?** If Wi-Fi Ch 11 congestion is unavoidable or legacy Zigbee devices refuse Ch 25, split onto two dedicated sticks with zero re-pairing using [EXIT_TO_DUAL_STICKS.md](EXIT_TO_DUAL_STICKS.md).

---

## CLI Helper & Bridge Diagnostics

Use [`scripts/zbt2_channel.py`](../scripts/zbt2_channel.py) and [`scripts/zbt2_enter_bootloader.py`](../scripts/zbt2_enter_bootloader.py) for guided migrations, consensus status, and live MG24 radio telemetry:

> [!WARNING]
> **Opening `-if00` requires stopping OTBR briefly:** `zbt2_channel.py status`, `zbt2_channel.py force`, and `zbt2_enter_bootloader.py --mode telem` all open CDC 0 (`-if00`). Closing `-if00` after `>= 250 ms` drops DTR and triggers a Thread `RESET_STACK`, so stop the **OpenThread Border Router** add-on before running them and start it again afterward.

> [!NOTE]
> **HA OS prerequisites:** Running these CLI helpers from Home Assistant OS requires `pyserial` (`pip install pyserial`) and **Protection Mode** disabled on the **Advanced SSH & Web Terminal** add-on to access `/dev/serial/by-id/...`.

```bash
# Inspect active home channel and per-IID requested channels
python3 scripts/zbt2_channel.py status --port <IF00_PORT>

# Inspect live MG24 radio telemetry (frames, drops, CCA failures, active_ch, req_ch)
python3 scripts/zbt2_enter_bootloader.py --port <IF00_PORT> --mode telem

# Print an interactive step-by-step alignment plan (e.g., moving to Apple Ch 25)
python3 scripts/zbt2_channel.py guide 25

# Emergency override: force coordinated home channel via vendor prop 0x3F01 (11..=26)
# WARNING: Sends NO over-the-air announcement (Mgmt_NWK_Update_req or Thread Pending
# Dataset) and IMMEDIATELY disconnects all devices still on the old channel unless both
# meshes already moved! Use only when one host stack is offline/wedged.
python3 scripts/zbt2_channel.py force --port <IF00_PORT> 25
```

Under the hood, the ESP32-S3 bridge command mode (`150 → 300 → 1200` baud on `-if00`) exposes two non-intrusive diagnostic queries alongside `'s'` (bridge stats including `uart_rx_ovf` and `uart_frame_err`):

| Command | Spinel Property | Output |
| :--- | :--- | :--- |
| **`c`** | `0x3F01` (`HOME_CHANNEL`) | `active_ch=<n> req_thread=<n> req_zigbee=<n> flags=<bits>` (`bit 0 = Thread active`, `bit 1 = Zigbee active`, `bit 2 = pending switch`) |
| **`t`** | `0x3F02` (`TELEMETRY_V2`, `116 B`, falls back to `0x3F00` v1 `96 B`) | `mg24_ver`, `rx_frames`, `tx_frames`, `fcs_drops`, `cca_fail`, `tx_aborted`, `acks_dropped`, `eusart_rxof`, `rx_fifo_ovf`, `active_ch`, `req_ch=<th,zb>` |

---

## Next Steps

- Ready to save your network keys before flashing? Continue to [Step 1 of the Backup & Restore Guide](BACKUP_AND_RESTORE.md#step-1--take-a-full-home-assistant-backup-2-minutes).
- Channels already matched and backups saved? Jump straight to [Step 3 of the Quickstart Guide (Install Firmware)](QUICKSTART_HOME_ASSISTANT.md#step-3--install-firmware-on-your-zbt-2).
- Want to move back onto two separate sticks on orthogonal channels (e.g., Zigbee Ch 15 + Thread Ch 25)? Follow [EXIT_TO_DUAL_STICKS.md](EXIT_TO_DUAL_STICKS.md).
