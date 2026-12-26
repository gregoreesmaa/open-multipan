# <img src="web/favicon.svg" alt="Open-MultiPAN icon" width="28" height="28"> Open-MultiPAN [![CI](https://github.com/gregoreesmaa/open-multipan/actions/workflows/ci.yml/badge.svg)](https://github.com/gregoreesmaa/open-multipan/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/gregoreesmaa/open-multipan)](https://github.com/gregoreesmaa/open-multipan/releases/latest)

Run **Thread (Matter)** and **Zigbee (ZHA or Zigbee2MQTT 2.x)** together on **one Home Assistant Connect ZBT-2** with stock HA integrations, **zero extra add-ons**, and **zero re-pairing**.

**[Open Web Flasher (Chrome / Edge)](https://gregoreesmaa.github.io/open-multipan/)** | [CLI (`zbt2_flash.py`)](docs/QUICKSTART_HOME_ASSISTANT.md#step-3--install-firmware-on-your-zbt-2) | [Revert to Stock (< 60 s)](docs/REVERT_TO_STOCK.md)

**Connect ZBT-2 only** (not ZBT-1/Sonoff/SLZB) | Daily-driven on 76 devices | **100% Thread & Zigbee delivery**

## How It Compares

| Option | Hardware | Protocols | Why pick it | Trade-off |
| :--- | :--- | :--- | :--- | :--- |
| **Open-MultiPAN (`v1.0.1`)** | **1x ZBT-2** | **Thread + Zigbee** | Uses your ZBT-2; zero extra add-ons; independent restarts; zero-re-pair migration; any shared ch `11..=26` | Single shared channel; single stick; unofficial firmware |
| **Two-Dongle Setup** | 2x USB sticks | Thread + Zigbee | Separate channels & radios; official HA recommendation | Extra stick (~$25-40) & 2 USB ports |
| **Dual-Radio Box** (SLZB-MR1-MR3) | 1x PoE/USB box | Thread + Zigbee | Separate channels; PoE placement; no USB passthrough (great for VMs) | New hardware to buy; extra web UI |
| **Retired HA MultiPAN add-on** | 1x ZBT-1/Sonoff/Yellow | Thread + Zigbee | Works on older single-chip sticks | **Retired by HA** (fork is Z2M-only); restarts drop both networks |
| **Stock ZBT-2 Firmware** | 1x ZBT-2 | Zigbee **or** Thread | Official Nabu Casa support; lowest Zigbee slow-packet spikes (`61-75 ms`) | One protocol only per stick |

> **Bottom line:** Already own a ZBT-2 and want both Thread and Zigbee on one stick? Use **Open-MultiPAN**. Want official support or separate channels? Use **two dongles** (or a **PoE box** for VMs).

## Real-World Benchmarks (`v1.0.1`)

Measured on a **Connect ZBT-2** + Pi 5 (Channel 15, after a 20 s post-`router` settle window; `v1.0.0` baseline unchanged in `v1.0.1`):

| Test | Firmware | Delivery | Typical (`p50`) | Busy-moment (`p95`) |
| :--- | :--- | :---: | ---: | ---: |
| **Zigbee** *(108 light/dimmer/group cmds)* | Stock EmberZNet 7.5.1.0 *(Zigbee-only)* | 100% | `49-58 ms` | `61-75 ms` |
| **Zigbee** *(+ live 17-neighbor Thread)* | **Open-MultiPAN `v1.0.1`** | **100%** | **`35-83 ms`** | `109-151 ms` |
| **Thread** *(240 `ot-ctl ping` ICMPv6 pkts)* | Official Stock OT RCP 2.7.2.0 *(Thread-only)* | 100% | `22-24 ms` | `58-60 ms` |
| **Thread** *(+ live 35-device Zigbee)* | **Open-MultiPAN `v1.0.1`** | **100%** | **`21 ms`** | **`35-41 ms`** |

*Note: Zigbee startup used `--no-restore` warm routes (`0.6 s` vs `9.5 s` cold stock); Thread numbers measure `ot-ctl ping` mesh RTT (not full Matter app-layer latency). Full tables in [docs/TESTING.md](docs/TESTING.md#v100-5-stack-benchmark-channel-15-3-rounds) and [`open-znp`](https://github.com/gregoreesmaa/open-znp).*

## Install in 3 Steps

1. **Align channels & back up (don't skip!):** Open-MultiPAN is **channel-agnostic across `11..=26`** – put Thread and Zigbee on **any** shared 2.4 GHz channel that fits your Wi-Fi and existing hubs (e.g., Ch 12, 15, 20, or 25; [Channel Guide](docs/CHANNEL_ALIGNMENT.md#which-one-should-i-move-which-is-easier) / [`scripts/zbt2_channel.py`](scripts/zbt2_channel.py), with zero-downtime two-party consensus – if Apple/Google shares Thread, move Zigbee) and take a 2-minute [Backup](docs/BACKUP_AND_RESTORE.md#step-1--take-a-full-home-assistant-backup-2-minutes) so existing devices migrate with zero re-pairing.
2. **Flash in Chrome / Edge:** Stop the Thread add-on & Zigbee2MQTT (disable ZHA), then run the **[Web Flasher](https://gregoreesmaa.github.io/open-multipan/)** (or `python3 scripts/zbt2_flash.py install`).
3. **Plug in & verify:** Use a **USB 2.0 port + extension cable**; point Thread to **`-if00`** and ZHA (`ZNP`, `460800`) or Zigbee2MQTT (`zstack`) to **`-if02`** (*ignore HA's ZHA popup on `-if00`*). Run the [2-minute check](docs/QUICKSTART_HOME_ASSISTANT.md#step-6--2-minute-check) or [Revert to Stock](docs/REVERT_TO_STOCK.md) anytime.

## Good to Know

- **Zero-re-pair upgrades:** Future updates via the Web Flasher **Upgrade** button keep your paired ZHA/Z2M devices automatically.
- **Reversible in < 60 s:** Normally software-only; if power cuts mid-way through first install, you may need to press the internal recovery button.
- **Unofficial community firmware:** Provided AS-IS (no Nabu Casa affiliation, uncertified, voids FCC/CE radio certification - revert to stock before asking Nabu Casa for support). See [docs/LEGAL_AND_COMPLIANCE.md](docs/LEGAL_AND_COMPLIANCE.md).

## Docs & License

- **Guides:** [Quickstart](docs/QUICKSTART_HOME_ASSISTANT.md) | [Channels](docs/CHANNEL_ALIGNMENT.md) | [Channel Helper](scripts/zbt2_channel.py) | [Backup](docs/BACKUP_AND_RESTORE.md) | [Revert](docs/REVERT_TO_STOCK.md) | [Exit to Dual Sticks](docs/EXIT_TO_DUAL_STICKS.md) | [Troubleshooting](docs/TROUBLESHOOTING.md) | [Changelog](CHANGELOG.md)
- **Technical:** [Architecture](ARCHITECTURE.md) | [Benchmarks & Testing](docs/TESTING.md) | [Hardware](docs/ZBT2_HARDWARE_REFERENCE.md) | [Board Guide](docs/ZBT2_MIGRATION_AND_BSP_GUIDE.md) | [Legal](docs/LEGAL_AND_COMPLIANCE.md) | [Contributing](CONTRIBUTING.md) | [Security](SECURITY.md) | [open-znp](https://github.com/gregoreesmaa/open-znp)
- **License:** Dual-licensed **MIT** ([LICENSE-MIT](LICENSE-MIT)) / **Apache-2.0** ([LICENSE-APACHE](LICENSE-APACHE)); third-party & Silicon Labs radio notices in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) and [NOTICE](NOTICE).
