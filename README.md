# <img src="web/favicon.svg" alt="Open-MultiPAN icon" width="28" height="28"> Open-MultiPAN [![Release](https://img.shields.io/badge/release-v0.1.1-blue)](https://github.com/gregoreesmaa/open-multipan/releases/tag/v0.1.1)

Run **Thread (for Matter)** and **Zigbee** together on one **Home Assistant Connect ZBT-2** USB stick. Your ZBT-2 simply appears as two USB ports – one for Thread and one for **Zigbee Home Automation (ZHA)** or **Zigbee2MQTT** – with no extra add-ons needed.

**Feels just like two dedicated sticks in everyday use:** Daily-driven on a real **76-device home** (IKEA, Aqara, Philips, and Shelly – lights, buttons, plugs, thermostats, relays, and sensors). In [multi-day live testing](docs/TESTING.md), **Zigbee** (**100% command delivery**, ~30–60 ms) and **Thread** (**99.9% packet delivery**, ~110–160 ms) match the snappy, reliable feel of stock single-protocol firmware – the latency gap is just Zigbee vs. Matter-over-Thread itself.

## What Works?

| Setup | Status | Notes |
| :--- | :---: | :--- |
| **Thread / Matter** | **Supported** | Stock Home Assistant Thread add-on on USB port 1 |
| **Zigbee** | **Supported** | **ZHA** (recommended) or **Zigbee2MQTT 2.x** on USB port 2 (both migrate without re-pairing) |
| **Other sticks** (ZBT-1, Sonoff, SLZB-06) | **Unsupported** | Connect ZBT-2 only; other sticks use different chips inside |

## How It Compares

| Option | Hardware | Best part | Trade-off |
| :--- | :--- | :--- | :--- |
| **Open-MultiPAN** | 1x Connect ZBT-2 | Uses your ZBT-2; stock HA (no extra add-on); independent Thread & Zigbee restarts | Shared radio & channel; single point of failure; early-stage unofficial firmware & custom Zigbee stack (Web Flasher updates) |
| **Two separate sticks** | 2 USB sticks | Separate radios & channels; independent failure domains; official HA recommendation | Extra stick (~$25–40); 2 USB ports & cables |
| **Dual-radio box** (SLZB-MR1–MR3) | 1 Ethernet/USB box | Separate radios & channels; Ethernet/PoE placement; no USB passthrough (great for VMs) | New hardware to buy; separate box web UI & firmware |
| **Silicon Labs add-on** *(HA add-on retired)* | 1 radio chip (ZBT-1, ZBDongle-E, iHost, Yellow) | Works on older single-chip sticks | Official HA add-on retired (active SONOFF/iHost fork is Zigbee2MQTT-only); coupled add-on (restarts drop both networks); shared channel & stability issues |

> **Quick pick:** Already own a ZBT-2, can share one channel, and don't mind early-stage unofficial firmware? Follow the 3 steps below to try **Open-MultiPAN**. Want official set-and-forget support or separate channels? Adding a second ~$30 stick is usually the safer bet (or a **dual-radio box** if you run HA in a VM or want Ethernet/PoE placement).

## How to Try It (3 Steps)

1. **Align channels & back up:** Make sure Thread and Zigbee share one 2.4 GHz channel ([Channel Alignment Guide](docs/CHANNEL_ALIGNMENT.md#which-one-should-i-move-which-is-easier)), then [back up your networks](docs/BACKUP_AND_RESTORE.md#step-1--take-a-full-home-assistant-backup-2-minutes) (3 minutes).
2. **Flash & connect:** Use the **[Web Flasher](https://gregoreesmaa.github.io/open-multipan/)** (recommended – desktop Chrome/Edge, zero installs), or `python3 scripts/zbt2_flash.py install` (headless Linux, SSH, Firefox/Safari) / [manual commands](docs/QUICKSTART_HOME_ASSISTANT.md#step-3--install-firmware-on-your-zbt-2), then follow [Steps 4–6 of the Quickstart Guide](docs/QUICKSTART_HOME_ASSISTANT.md#step-4--connect-thread-if00) to connect Thread and ZHA (or Zigbee2MQTT).
3. **Verify – or revert anytime:** Run the [2-minute check](docs/QUICKSTART_HOME_ASSISTANT.md#step-6--2-minute-check), or return to official Nabu Casa firmware anytime with [Revert to Stock](docs/REVERT_TO_STOCK.md).

## Good to Know

- **Shared radio & 2.4 GHz channel:** Thread and Zigbee share one radio and channel – moving one to match usually takes a few minutes (if an Apple/Google hub locks Thread's channel, move Zigbee instead; see the [Channel Alignment Guide](docs/CHANNEL_ALIGNMENT.md)).
- **Reversible in under a minute (one caveat):** Usually done in software without opening the stick; if power fails mid-way through the first-time install, you may need to open the case and press the internal recovery button.
- **Upgrading without re-pairing:** Use the Web Flasher's **Upgrade** or `python3 scripts/zbt2_flash.py upgrade` to update newer releases while automatically keeping your paired Zigbee devices.
- **Unofficial & experimental:** Unofficial, community-maintained software provided AS-IS (no commercial support or warranty), not affiliated with Nabu Casa, uncertified by CSA or Thread Group, and voids FCC/CE radio certification (with ZBT-2's `+4.16 dBi` antenna, you are responsible for complying with local 2.4 GHz TX-power limits) – revert to official firmware before asking Nabu Casa for support.

## Guides & Docs

- **User guides:** [Quickstart](docs/QUICKSTART_HOME_ASSISTANT.md) · **[Channel Alignment](docs/CHANNEL_ALIGNMENT.md)** · [Backup & Restore](docs/BACKUP_AND_RESTORE.md) · [Revert to Stock](docs/REVERT_TO_STOCK.md) · [Troubleshooting](docs/TROUBLESHOOTING.md) · [Changelog](CHANGELOG.md)
- **Developer & hardware:** [Architecture](ARCHITECTURE.md) · [Testing](docs/TESTING.md) · [Hardware Reference](docs/ZBT2_HARDWARE_REFERENCE.md) · [Board Guide](docs/ZBT2_MIGRATION_AND_BSP_GUIDE.md) · [Legal & Compliance](docs/LEGAL_AND_COMPLIANCE.md) · [Spec Index](docs/SPEC_INDEX.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

## License

Source code is dual-licensed under **MIT** ([LICENSE-MIT](LICENSE-MIT)) or **Apache-2.0** ([LICENSE-APACHE](LICENSE-APACHE)), at your option, except for two Apache-2.0-only derived files listed in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md). See [NOTICE](NOTICE) and [docs/LEGAL_AND_COMPLIANCE.md](docs/LEGAL_AND_COMPLIANCE.md) for commercial adoption, attribution, and binary boundary details.

Prebuilt firmware downloads include radio software from Silicon Labs – see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual-licensed as above, without any additional terms or conditions (except modifications to the two Apache-2.0-only derived files listed in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md), which remain under Apache-2.0).

**Export Control & Encryption Notice:** This repository includes publicly available open-source cryptographic software implementing standard IEEE 802.15.4 / Thread / Zigbee AES-128-CCM* security. Under the U.S. Export Administration Regulations (`15 CFR §§ 734.3(b)(3), 734.7(c)`) and the Wassenaar Arrangement General Software Note (GSN), publicly available open-source encryption source code is not subject to the EAR upon public release. Users and commercial redistributors remain responsible for complying with all applicable local import, export, and cryptographic regulations in their jurisdictions.
