# <img src="web/favicon.svg" alt="Open-MultiPAN icon" width="28" height="28"> Open-MultiPAN [![Release](https://img.shields.io/badge/release-v0.1.1-blue)](https://github.com/gregoreesmaa/open-multipan/releases/tag/v0.1.1)

Run **Thread (for Matter)** and **Zigbee** together on one **Home Assistant Connect ZBT-2** USB stick. Your ZBT-2 simply appears as two USB ports – one for Thread and one for **Zigbee Home Automation (ZHA)** or **Zigbee2MQTT** – with no extra add-ons needed.

**Feels just like two dedicated sticks in everyday use:** Daily-driven on a real **76-device home** (IKEA, Aqara, Philips, and Shelly – lights, buttons, plugs, thermostats, relays, and sensors). In [multi-day live testing](docs/TESTING.md), **Zigbee** (**100% command delivery**, ~30–60 ms) and **Thread** (**99.9% packet delivery**, ~110–160 ms) match the snappy, reliable feel of stock single-protocol firmware – the latency gap is just Zigbee vs. Matter-over-Thread itself.

## What Works?

| Setup | Status | Notes |
| :--- | :---: | :--- |
| **Thread / Matter** | **Supported** | Stock Home Assistant Thread add-on on USB port 1 |
| **Zigbee** | **Supported** | **ZHA** (recommended; migrate without re-pairing) or **Zigbee2MQTT 2.x** on USB port 2 |
| **Other sticks** (ZBT-1, Sonoff, SLZB-06) | **Unsupported** | Connect ZBT-2 only; other sticks use different chips inside |

## How to Try It (3 Steps)

1. **Align channels & back up:** Make sure Thread and Zigbee share one 2.4 GHz channel ([Channel Alignment Guide](docs/CHANNEL_ALIGNMENT.md#which-one-should-i-move-which-is-easier)), then [back up your networks](docs/BACKUP_AND_RESTORE.md#step-1--take-a-full-home-assistant-backup-2-minutes) (3 minutes).
2. **Flash & connect:** Use the **[Web Flasher](https://gregoreesmaa.github.io/open-multipan/)** (recommended – desktop Chrome/Edge, zero installs), or `python3 scripts/zbt2_flash.py install` (headless Linux, SSH, Firefox/Safari) / [manual commands](docs/QUICKSTART_HOME_ASSISTANT.md#step-3--install-firmware-on-your-zbt-2), then follow [Steps 4–6 of the Quickstart Guide](docs/QUICKSTART_HOME_ASSISTANT.md#step-4--connect-thread-if00) to connect Thread and ZHA (or Zigbee2MQTT).
3. **Verify – or revert anytime:** Run the [2-minute check](docs/QUICKSTART_HOME_ASSISTANT.md#step-6--2-minute-check), or return to official Nabu Casa firmware anytime with [Revert to Stock](docs/REVERT_TO_STOCK.md).

## Good to Know

- **Shared 2.4 GHz channel & airtime:** Thread and Zigbee share one radio and channel – moving Thread or Zigbee to match usually takes a few minutes (see the [Channel Alignment Guide](docs/CHANNEL_ALIGNMENT.md); only use a second stick if you strictly require separate channels simultaneously).
- **Reversible in under a minute (one caveat):** Usually done in software without opening the stick; if power fails mid-way through the first-time install, you may need to open the case and press the internal recovery button.
- **Upgrading without re-pairing:** Use the Web Flasher's **Upgrade** or `python3 scripts/zbt2_flash.py upgrade` to update newer releases while automatically keeping your paired Zigbee devices.
- **Unofficial & experimental:** Not affiliated with Nabu Casa and voids FCC/CE radio certification – revert to official firmware before asking Nabu Casa for support.

## Guides & Docs

- **User guides:** [Quickstart](docs/QUICKSTART_HOME_ASSISTANT.md) · **[Channel Alignment](docs/CHANNEL_ALIGNMENT.md)** · [Backup & Restore](docs/BACKUP_AND_RESTORE.md) · [Revert to Stock](docs/REVERT_TO_STOCK.md) · [Troubleshooting](docs/TROUBLESHOOTING.md) · [Changelog](CHANGELOG.md)
- **Developer & hardware:** [Architecture](ARCHITECTURE.md) · [Testing](docs/TESTING.md) · [Hardware Reference](docs/ZBT2_HARDWARE_REFERENCE.md) · [Board Guide](docs/ZBT2_MIGRATION_AND_BSP_GUIDE.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

## License

Source code is dual-licensed under **MIT** ([LICENSE-MIT](LICENSE-MIT)) or **Apache-2.0** ([LICENSE-APACHE](LICENSE-APACHE)).
Prebuilt firmware downloads include radio software from Silicon Labs – see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
