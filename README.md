# Open-MultiPAN

[![Release](https://img.shields.io/badge/release-v0.1.0-blue)](https://github.com/gregoreesmaa/open-multipan/releases/tag/v0.1.0)

Run **Thread (for Matter)** and **Zigbee** at the same time on a single **Home Assistant Connect ZBT-2** USB stick. Works with standard Home Assistant **Thread** and **Zigbee Home Automation (ZHA)** or **Zigbee2MQTT** — no extra helper add-ons needed, and reversible in under a minute without opening the stick.

**Tested daily on a real 76-device home network** with **IKEA, Aqara, Philips, and Shelly** devices (lights, buttons, smart plugs, thermostats, relays, and sensors) — both **Thread** (99.9% delivery, ~110–160 ms response) and **Zigbee** (100% delivery, ~30–60 ms response) run reliably side by side.

After installing, your Connect ZBT-2 appears to Home Assistant as two USB ports — one for Thread and one for Zigbee — sharing its built-in 2.4 GHz radio.

## What Works?

| Setup | Status | Notes |
| :--- | :---: | :--- |
| **Thread / Matter** | **Supported** | Uses Home Assistant's standard Thread add-on on the first USB port |
| **Zigbee Home Automation (ZHA)** | **Recommended** | Uses Home Assistant's built-in ZHA on the second USB port (migrate without re-pairing) |
| **Zigbee2MQTT** | **Supported** | Works with Zigbee2MQTT 2.x on the second USB port |
| **Other USB sticks** (ZBT-1, Sonoff, SLZB-06) | **Unsupported** | Connect ZBT-2 only; other sticks use different chips inside |

## How to Try It (3 Steps)

1. **Back up & download:** [Back up your Thread and Zigbee networks in Home Assistant](docs/BACKUP_AND_RESTORE.md), then download the two firmware files from the [v0.1.0 Release](https://github.com/gregoreesmaa/open-multipan/releases/tag/v0.1.0).
2. **Install & connect:** Follow the [Quickstart Guide](docs/QUICKSTART_HOME_ASSISTANT.md) to install the firmware on your ZBT-2 and point Home Assistant's Thread and ZHA (or Zigbee2MQTT) integrations to its two USB ports.
3. **Test — or switch back anytime:** Run the 2-minute check in the guide, or return to official Nabu Casa firmware anytime with the [Revert to Stock Guide](docs/REVERT_TO_STOCK.md).

## Good to Know Before You Install

- **Shared 2.4 GHz wireless channel:** Thread and Zigbee must share the same 2.4 GHz channel — which works great for normal home use. If you need them on different channels, use two separate sticks.
- **Easy to undo (with one caveat):** Normally reversible in software in under a minute; if power is lost partway through the first-time install, you may need to open the plastic case and press the internal recovery button.
- **Safe future upgrades:** When upgrading to a newer release later, follow the upgrade steps in the [Quickstart Guide](docs/QUICKSTART_HOME_ASSISTANT.md) so you keep your paired Zigbee devices.
- **Unofficial & experimental:** Not affiliated with Nabu Casa and voids official FCC/CE radio certification. Switch back to official firmware before asking Nabu Casa for support.

## Guides & Docs

- **[Quickstart Guide](docs/QUICKSTART_HOME_ASSISTANT.md)** — Step-by-step backup, install, Home Assistant setup, and safe upgrades
- **[Backup & Restore](docs/BACKUP_AND_RESTORE.md)** — Step-by-step backups, migration, and restore for Thread, ZHA, and Zigbee2MQTT
- **[Revert to Stock](docs/REVERT_TO_STOCK.md)** — Return your ZBT-2 to official Nabu Casa firmware
- **[Troubleshooting](docs/TROUBLESHOOTING.md)** — Fixes for installing, USB ports, Home Assistant setup, and Wi-Fi interference
- **[Changelog](CHANGELOG.md)** — Release notes and version history

**Developer & hardware docs:** [Architecture](ARCHITECTURE.md) · [Testing](docs/TESTING.md) · [Hardware Reference](docs/ZBT2_HARDWARE_REFERENCE.md) · [Board Guide](docs/ZBT2_MIGRATION_AND_BSP_GUIDE.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Third-Party Licenses](THIRD_PARTY_LICENSES.md)

## License

Source code in this repository is open source under **MIT** ([LICENSE-MIT](LICENSE-MIT)) or **Apache-2.0** ([LICENSE-APACHE](LICENSE-APACHE)).
Prebuilt radio firmware downloads include radio software from the chipmaker (Silicon Labs) — see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
