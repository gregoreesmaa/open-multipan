# Aligning Thread and Zigbee Channels

Open-MultiPAN shares your Connect ZBT-2's single 2.4 GHz radio between Thread (Matter) and Zigbee, so both networks need to use the same wireless channel. The good news is that moving one of them usually takes just a few minutes in the Home Assistant UI, with no need to re-pair your smart home from scratch.

> [!NOTE]
> **Already on the same channel?** Check before moving anything:
> - **Thread:** **Settings → Devices & services → Thread → Configure** → click **ⓘ** next to your preferred network and note the **Channel**.
> - **ZHA:** **Settings → Devices & services → Zigbee Home Automation → Configure → Network information** → note the **Channel**.
> - **Zigbee2MQTT:** **Zigbee2MQTT → Settings → Settings → Advanced → Zigbee channel**.
>
> If both networks already match (and aren't on Channel `26`), continue to [Step 1 of the Backup & Restore Guide](BACKUP_AND_RESTORE.md#step-1--take-a-full-home-assistant-backup-2-minutes).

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

Thread and Zigbee both share the 2.4 GHz band with Wi-Fi, so if you have a choice, pick a channel that sits cleanly between standard 20 MHz Wi-Fi channels (**1, 6, and 11**):

| Zigbee / Thread Channel | 2.4 GHz Wi-Fi Overlap (20 MHz) | Recommendation |
| :--- | :--- | :--- |
| **15** | Sits neatly between Wi-Fi Ch 1 and Ch 6 | **Great choice** – widely supported and low interference |
| **20** | Sits neatly between Wi-Fi Ch 6 and Ch 11 | **Great choice** – balanced gap between busy Wi-Fi channels |
| **25** | Sits above Wi-Fi Ch 11 | **Great choice** – very quiet if Ch 11 isn't overly crowded |
| **26** | Above Wi-Fi Ch 11 | **Avoid** – lower regulatory transmit power limits in many regions and unsupported by some older Zigbee devices |

> [!TIP]
> **Lock your router's 2.4 GHz Wi-Fi channel width to 20 MHz (not 40 MHz).** A 40 MHz Wi-Fi channel spans almost half the 2.4 GHz band and leaves very little room for Thread and Zigbee to breathe.

---

## Guide A – Moving Thread (Matter) to a New Channel

*Choose this guide when Home Assistant owns your Thread network and you want to move Thread to match your existing Zigbee channel.*

> [!WARNING]
> **Skip Guide A if an Apple HomePod, Apple TV, or Google Nest shares your Thread network.** Apple and Google border routers manage their own Thread channel and may override your change or split your mesh into two islands. Use **[Guide B](#guide-b--moving-zigbee-to-a-new-channel)** to move Zigbee to their Thread channel instead.

### Move Thread in the Home Assistant UI

*Already running Open-MultiPAN? Disable ZHA or stop Zigbee2MQTT first so the stick unlocks the channel when the 5-minute countdown finishes, then re-enable it afterward.*

1. In Home Assistant, go to **Settings → Devices & services → Thread → Configure**.
2. Find your **OpenThread Border Router** under your preferred network and click the **`⋮`** menu next to it.
3. Select **Change channel**, pick your target channel (matching your Zigbee channel), and confirm.
4. Wait for the automatic **5-minute** channel-switch countdown to finish.
5. Refresh the page afterward to confirm the network now shows the new channel.

### What Happens to Your Matter-over-Thread Devices

- **Plugged-in devices** (smart plugs, bulbs, switches, thermostats) receive the countdown ahead of time and switch to the new channel together cleanly.
- **Battery-powered devices** switch automatically on their next scheduled check-in. Occasionally, a deeply sleeping battery sensor may miss the 5-minute window; if one stays unavailable after a few minutes, press its button or briefly power-cycle it so it rejoins on the new channel.

<details>
<summary>Optional: Change Thread channel via command line (<code>ot-ctl</code>)</summary>

If you prefer the terminal (requires the **Advanced SSH & Web Terminal** add-on with **Protection Mode** disabled), you can schedule a Pending Operational Dataset change directly. Replace `<CH>` with your target channel (for example, `15`) and `<NEW_TS>` with an integer strictly higher than the current `Active Timestamp` printed by `ot-ctl dataset active`:

```bash
docker exec app_core_openthread_border_router ot-ctl dataset init active
docker exec app_core_openthread_border_router ot-ctl dataset channel <CH>
docker exec app_core_openthread_border_router ot-ctl dataset activetimestamp <NEW_TS>
docker exec app_core_openthread_border_router ot-ctl dataset pendingtimestamp <NEW_TS>
docker exec app_core_openthread_border_router ot-ctl dataset delay 60000
docker exec app_core_openthread_border_router ot-ctl dataset commit pending
```

*(On older Home Assistant OS installs, the container name is `addon_core_openthread_border_router` instead of `app_core_openthread_border_router`.)*

Wait about 60–90 seconds, then verify the move with:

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

1. **Already running Open-MultiPAN?** Stop the **OpenThread Border Router** add-on first so the radio unlocks the channel for ZHA *(skip if you haven't flashed Open-MultiPAN yet)*.
2. In Home Assistant, go to **Settings → Devices & services → Zigbee Home Automation → Configure → Network information → click the pencil icon next to Channel (Change channel)** *(older HA: **Network Settings**)*.
3. Pick the **exact channel number** that matches your Thread network. **Do not pick Smart** – ZHA's Smart option picks its own channel by scanning for a quiet channel, which may not match Thread.
4. If you previously pinned `channel:` or `channels:` under `zha.zigpy_config.network` in `/config/configuration.yaml`, update those numbers to match the new channel as well *(most users can skip this)*.
5. Once ZHA finishes switching, restart the **OpenThread Border Router** add-on if you stopped it in Step 1.

### Option 2 – Zigbee2MQTT 2.x

*Already running Open-MultiPAN? Stop the **OpenThread Border Router** add-on first, then start it again after Zigbee2MQTT finishes moving channels.*

1. Open **Zigbee2MQTT → Settings → Settings → Advanced → Zigbee channel** (or edit `advanced.channel` in Zigbee2MQTT's `configuration.yaml`).
2. Enter the exact channel number matching your Thread network and click **Submit / Save**.
3. **Restart Zigbee2MQTT.** On startup, Zigbee2MQTT broadcasts the live channel change to your mesh automatically.

> [!CAUTION]
> **Two Zigbee2MQTT traps to avoid:**
> 1. **Never change `advanced.channel` on the same boot as restoring your backup (`coordinator_backup.json`) onto a fresh stick.** Zigbee2MQTT will see a channel mismatch and wipe your device database (`database.db`). Either change the channel *before* migrating to the new stick, or restore on the old channel first and change `advanced.channel` on a second restart.
> 2. **Do not delete your backup (`coordinator_backup.json`) on Zigbee2MQTT 2.x.** That is outdated forum advice from Zigbee2MQTT 1.x and will force you to re-pair every single device.

### What to Expect After Moving Zigbee (Waking Up Battery Sensors)

- **Plugged-in routers** (bulbs, smart plugs, wired switches, wired thermostats) typically follow the channel-change broadcast within **1–2 minutes**.
- **Battery-powered sleepy sensors** (especially older Aqara / Xiaomi sensors and some IKEA buttons) can take up to **24 hours** to notice the move, or may sleep right through the 5-second broadcast.
  - To nudge a sleepy sensor back online, **short-press its pairing/wake button** or **pull and reinsert its battery** briefly.
  - If a stubborn sensor still stays offline, put ZHA or Zigbee2MQTT into **Permit join** and **re-pair it in place without deleting the device**. Re-pairing in place reconnects it on the new channel while keeping all of your Home Assistant entity IDs, dashboards, and automations intact.

---

## Next Steps

- Ready to save your network keys before flashing? Continue to [Step 1 of the Backup & Restore Guide](BACKUP_AND_RESTORE.md#step-1--take-a-full-home-assistant-backup-2-minutes).
- Channels already matched and backups saved? Jump straight to [Step 3 of the Quickstart Guide (Install Firmware)](QUICKSTART_HOME_ASSISTANT.md#step-3--install-firmware-on-your-zbt-2).
