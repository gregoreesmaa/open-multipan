# <img src="web/favicon.svg" alt="Open-MultiPAN icon" width="28" height="28"> Open-MultiPAN [![CI](https://github.com/gregoreesmaa/open-multipan/actions/workflows/ci.yml/badge.svg)](https://github.com/gregoreesmaa/open-multipan/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/gregoreesmaa/open-multipan)](https://github.com/gregoreesmaa/open-multipan/releases/latest)

Run **Thread (Matter)** and **Zigbee (ZHA or Zigbee2MQTT 2.x)** together on **one Home Assistant Connect ZBT-2** with stock Home Assistant integrations, **zero extra add-ons**, and **zero re-pairing**.

**[Open Web Flasher (Chrome / Edge)](https://gregoreesmaa.github.io/open-multipan/)** | [CLI (`zbt2_flash.py`)](docs/QUICKSTART_HOME_ASSISTANT.md#step-3--install-firmware-on-your-zbt-2) | [Revert to Stock (< 60 s)](docs/REVERT_TO_STOCK.md)

**Connect ZBT-2 only** (not ZBT-1, Sonoff, or SLZB-06) | Daily-driven on a 76-device home mesh | **100% Thread & Zigbee delivery**

## How It Compares

| Option | Hardware | Protocols | Why pick it | Honest trade-off |
| :--- | :--- | :--- | :--- | :--- |
| **Open-MultiPAN (`v1.0.0`)** | **1x Connect ZBT-2** | **Thread + Zigbee** | Uses your existing ZBT-2; stock HA Thread add-on + ZHA/Z2M (zero extra add-ons); **100% Thread & Zigbee delivery**; **independent Thread & Zigbee restarts**; **zero-re-pair migration** | Shared radio & 2.4 GHz channel; single stick means one point of failure; unofficial community firmware |
| **Retired HA MultiPAN add-on** | 1x single-chip stick (ZBT-1, Sonoff, Yellow) | Thread + Zigbee | Runs on older single-chip sticks | **Officially retired by HA** (active SONOFF/iHost fork is Zigbee2MQTT-only); restarting one protocol drops both networks; shared channel & stability issues |
| **Two-Dongle Setup** | 2x USB sticks | Thread + Zigbee | Separate radios & channels; if one stick fails, the other network stays up; official HA recommendation | Extra stick (~$25-40); 2 USB ports & extension cables |
| **Dual-Radio Box** (SLZB-MR1-MR3) | 1x Ethernet/USB box | Thread + Zigbee | Separate radios & channels; Ethernet/PoE placement; no USB passthrough (great for VMs) | New hardware to buy; separate box web UI & firmware |
| **Stock Zigbee-Only** (EmberZNet) | 1x Connect ZBT-2 (stock) | Zigbee only | Official Nabu Casa support; lowest slow-packet spikes (`61-75 ms`) with zero Thread radio sharing | **No Thread / Matter** on the stick (requires a second stick or separate Thread router) |

> **Bottom line:** Already own a Connect ZBT-2, can put Thread and Zigbee on one 2.4 GHz channel, and want both networks on one stick with independent restarts and 100% Thread & Zigbee delivery? **Open-MultiPAN** saves you a second stick. Want official Nabu Casa support, separate channels, or two sticks so one failure cannot affect the other network? Pick a **two-dongle setup** (or a **dual-radio PoE box** for VMs).

## Real-World Performance Benchmark (v1.0.0)

Measured on a **Connect ZBT-2** + Raspberry Pi 5 on **Channel 15** (both benchmarks run after a **20 s post-`router` settle window**).

**Zigbee** (3 rounds, 108 commands: two 1-hop smart lights/plugs, an 8-step dimmer burst, and a 2-light room group):

| Setup | Startup | Reliability | Single light typical / slow (`p50 / p95`) | Dimmer burst (`p50 / p95`) | Room group (`p50 / p95`) |
| :--- | ---: | :---: | ---: | ---: | ---: |
| **Stock EmberZNet 7.5.1.0** *(Zigbee-only baseline)* | 9.5 s | **108/108 (100%)** | `51.0-51.4` / `60.5-62.7 ms` | `49.0` / `63.1 ms` | `57.8` / `74.9 ms` |
| **Open-MultiPAN `v1.0.0`** *(Zigbee + live 17-neighbor Thread on 1 antenna)* | **0.6 s\*** | **108/108 (100%)** | **`34.5-60.1`** / `109.2-149.0 ms` | `56.8` / `151.1 ms` | `83.2` / `138.9 ms` |

**Thread / Matter** (**Thread mesh ping** via `ot-ctl ping`, 240 ICMPv6 packets across 3 Thread routers: 180 standard @ 0.2 s + 60 rapid burst @ 0.05 s; measures Thread mesh ping, not full Matter app-layer command latency):

| Firmware | Delivery | Standard mesh ping typical / slow (`p50 / p95`) | Rapid burst typical / slow (`p50 / p95`) |
| :--- | :---: | ---: | ---: |
| **Official Stock OT RCP `2.7.2.0`** *(Thread/Matter-only baseline)* | **240/240 (100%)** | `22.0` / `60.0 ms` | `23.5` / `58.4 ms` |
| **Open-MultiPAN `v1.0.0`** *(Thread + live 35-device Zigbee on 1 antenna)* | **240/240 (100%)** | **`21.0`** / **`41.0 ms`** | **`21.0`** / **`35.3 ms`** |

> \* Zigbee Open-MultiPAN startup uses a `--no-restore` warm start with existing routes; occasional higher Zigbee `p95` spikes (`109-151 ms` vs. `61-75 ms`) are the normal cost of sharing one 2.4 GHz radio with live Thread traffic.

See [docs/TESTING.md](docs/TESTING.md#v100-5-stack-benchmark-channel-15-3-rounds) (full 5-stack Zigbee + [per-router Thread/Matter breakdown](docs/TESTING.md#v100-thread--matter-mesh-benchmark-channel-15-3-rounds)) and [`open-znp`](https://github.com/gregoreesmaa/open-znp).

## Install in 3 Steps

> [!IMPORTANT]
> **Before you flash (don't skip!):**
> 1. **Same 2.4 GHz channel:** Thread and Zigbee must use the same channel ([Channel Alignment Guide](docs/CHANNEL_ALIGNMENT.md#which-one-should-i-move-which-is-easier) - if Apple HomePod or Google Nest shares Thread, move Zigbee instead).
> 2. **2-minute backup:** Back up `thread.datasets` + ZHA/Z2M ([Backup Guide](docs/BACKUP_AND_RESTORE.md#step-1--take-a-full-home-assistant-backup-2-minutes)) so existing devices migrate with zero re-pairing.

1. **Step 1 - Back up & align channels:** Complete the [Channel Alignment Guide](docs/CHANNEL_ALIGNMENT.md#which-one-should-i-move-which-is-easier) and [Backup Guide](docs/BACKUP_AND_RESTORE.md#step-1--take-a-full-home-assistant-backup-2-minutes) above.
2. **Step 2 - Flash in Chrome / Edge:** Stop the Thread add-on and Zigbee2MQTT (and disable ZHA), then run the **[Web Flasher](https://gregoreesmaa.github.io/open-multipan/)** (or `python3 scripts/zbt2_flash.py install` for CLI / SSH).
3. **Step 3 - Plug in & verify:** Plug into a **USB 2.0 port + extension cable**, point the Thread add-on to **`-if00`** and ZHA (`ZNP`, `460800`) or Zigbee2MQTT (`zstack`) to **`-if02`** (*ignore HA's ZHA auto-discovery popup on `-if00`*), then run the [2-minute check](docs/QUICKSTART_HOME_ASSISTANT.md#step-6--2-minute-check) or [Revert to Stock](docs/REVERT_TO_STOCK.md) anytime in < 60 s.

## Good to Know

- **Zero-re-pair migration & upgrades:** Existing ZHA and Zigbee2MQTT networks migrate without re-pairing, and future updates via the Web Flasher's **Upgrade** button (or `python3 scripts/zbt2_flash.py upgrade`) keep your paired devices automatically.
- **Reversible in < 60 s (one caveat):** Returning to official Nabu Casa firmware normally takes under a minute in software; if power fails mid-way through the first-time install, you may need to open the case and press the internal recovery button.
- **Shared radio & 2.4 GHz channel:** Thread and Zigbee share one radio and channel, so heavy Thread bursts can briefly add ~50-90 ms to occasional Zigbee tail latency while keeping 100% delivery.
- **Unofficial community firmware:** Provided AS-IS with no affiliation to Nabu Casa, uncertified by CSA/Thread Group, and voids FCC/CE radio certification (you are responsible for local 2.4 GHz TX-power compliance) - revert to stock before asking Nabu Casa for support. See [docs/LEGAL_AND_COMPLIANCE.md](docs/LEGAL_AND_COMPLIANCE.md).

## Guides & Docs

- **User guides:** [Quickstart](docs/QUICKSTART_HOME_ASSISTANT.md) | [Channel Alignment](docs/CHANNEL_ALIGNMENT.md) | [Backup & Restore](docs/BACKUP_AND_RESTORE.md) | [Revert to Stock](docs/REVERT_TO_STOCK.md) | [Troubleshooting](docs/TROUBLESHOOTING.md) | [Changelog](CHANGELOG.md)
- **Developer & hardware:** [Architecture](ARCHITECTURE.md) | [Testing & Benchmarks](docs/TESTING.md) | [Hardware Reference](docs/ZBT2_HARDWARE_REFERENCE.md) | [Board Guide](docs/ZBT2_MIGRATION_AND_BSP_GUIDE.md) | [Legal & Compliance](docs/LEGAL_AND_COMPLIANCE.md) | [Spec Index](docs/SPEC_INDEX.md) | [Contributing](CONTRIBUTING.md) | [Security](SECURITY.md)
- **Zigbee coordinator stack:** Open-source Rust/C Zigbee 3.0 coordinator firmware lives in [gregoreesmaa/open-znp](https://github.com/gregoreesmaa/open-znp).

## License

Dual-licensed under **MIT** ([LICENSE-MIT](LICENSE-MIT)) or **Apache-2.0** ([LICENSE-APACHE](LICENSE-APACHE)), except two Apache-2.0-only derived files and Silicon Labs prebuilt radio components listed in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
See [NOTICE](NOTICE) and [docs/LEGAL_AND_COMPLIANCE.md](docs/LEGAL_AND_COMPLIANCE.md) for attribution, commercial use, and binary boundary details.
