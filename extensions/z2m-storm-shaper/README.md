# StormShaper — Zigbee2MQTT External Extension

> **Standalone repository:** StormShaper is now published independently at **[gregoreesmaa/z2m-storm-shaper](https://github.com/gregoreesmaa/z2m-storm-shaper)** for all Zigbee2MQTT 2.x users (`ember`, `zstack`, `deconz`, `zoh`). This in-repo copy is kept for `open-multipan`'s unified Tier 3 regression suite.

Zero-dependency Zigbee2MQTT external extension that eliminates Zigbee unicast storms (e.g. Home Assistant turning off 20 room lights at once on `adapter: zoh`) by coalescing same-group `ON`/`OFF` bursts into a single Groupcast (`disableDefaultResponse: true`), followed by a staggered `genOnOff.onOff` verification sweep with bounded corrective unicasts and instant supersede on newer user commands.

## Install (Home Assistant + Zigbee2MQTT)

1. Copy `storm_shaper.mjs` into your Zigbee2MQTT data directory:
   ```text
   /config/zigbee2mqtt/external_extensions/storm_shaper.mjs
   ```
2. On Zigbee2MQTT **v2.11+**, enable external JavaScript extensions in `configuration.yaml`:
   ```yaml
   advanced:
     enable_external_js: true
   ```
3. Ensure your room lights belong to a **Zigbee2MQTT Group** (Settings → Groups).
4. Restart Zigbee2MQTT; verify `StormShaper extension started` in the Z2M logs.

## Configuration (Optional)

Add a `storm_shaper:` block to Zigbee2MQTT `configuration.yaml` to override defaults:

```yaml
storm_shaper:
  coalesceWindowMs: 100     # Burst coalescing window (ms)
  minCoalesceCount: 2       # Minimum lights in same group to trigger Groupcast
  verifyDelayMs: 200        # Delay after Groupcast before staggered read sweep (ms)
  staggerMs: 25             # Spacing between per-bulb genOnOff.onOff reads (ms)
  retryDelayMs: 150         # Wait before re-verifying after a corrective unicast (ms)
  maxRetries: 2             # Max corrective confirmed unicasts per stubborn bulb
  requireFullGroupMatch: true # Safe default: only groupcast when all group members are commanded (set false to allow partial-group groupcasts)
```

## Verify Locally

```bash
node --test extensions/z2m-storm-shaper/storm_shaper.test.mjs
```
