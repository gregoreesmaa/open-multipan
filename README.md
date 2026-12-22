# <img src="web/favicon.svg" alt="Open-MultiPAN icon" width="28" height="28"> Open-MultiPAN [![CI](https://github.com/gregoreesmaa/open-multipan/actions/workflows/ci.yml/badge.svg)](https://github.com/gregoreesmaa/open-multipan/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/gregoreesmaa/open-multipan)](https://github.com/gregoreesmaa/open-multipan/releases/latest)

Run **Thread (for Matter)** and **Zigbee** together on one **Home Assistant Connect ZBT-2** USB stick. Your ZBT-2 simply appears as two USB ports – one for Thread and one for **Zigbee Home Automation (ZHA)** or **Zigbee2MQTT** – with no extra add-ons needed.

**Feels just like two dedicated sticks in everyday use:** Daily-driven on a real **76-device home** (IKEA, Aqara, Philips, and Shelly – lights, buttons, plugs, thermostats, relays, and sensors). In [multi-day live testing](docs/TESTING.md), **Zigbee** (**100% command delivery**, ~30–60 ms) and **Thread** (**99.9% packet delivery**, ~110–160 ms) match the snappy, reliable feel of stock single-protocol firmware – the latency gap is just Zigbee vs. Matter-over-Thread itself.

## What Works?

| Setup | Status | Notes |
| :--- | :---: | :--- |
| **Thread / Matter** | **Supported** | Stock Home Assistant Thread add-on on USB port 1 |
| **Zigbee** | **Supported** | **ZHA** (recommended) or **Zigbee2MQTT 2.x** on USB port 2 (both migrate without re-pairing) |
| **Other sticks** (ZBT-1, Sonoff, SLZB-06) | **Unsupported** | Connect ZBT-2 only; other sticks use different chips inside |

## How It Compares

| Option | Hardware | Best part | Honest trade-off |
| :--- | :--- | :--- | :--- |
| **Open-MultiPAN (`v1.0.0`)** | **1x Connect ZBT-2** | **Uses your existing ZBT-2**; stock HA OTBR + ZHA/Z2M (zero extra add-ons); **independent Thread & Zigbee restarts**; zero-re-pair migration; dual-OTA rollback | Shared radio & 2.4 GHz channel; single point of failure; unofficial community firmware & custom Zigbee stack ([`open-znp`](https://github.com/gregoreesmaa/open-znp)) |
| **Silicon Labs `cpcd` / MultiPAN add-on** *(HA add-on retired)* | 1 radio chip (ZBT-1, ZBDongle-E, iHost, Yellow) | Runs on older single-chip sticks | **Official HA add-on retired** (active SONOFF/iHost fork is Zigbee2MQTT-only); coupled host daemon (`cpcd` + `zigbeed` restarts drop both networks); shared channel & stability issues |
| **Two-Dongle Setup** | 2 USB sticks | **Separate radios & channels**; independent failure domains; official HA recommendation | Extra stick (~$25–40); 2 USB ports & extension cables |
| **Dual-Radio Box** (SLZB-MR1–MR3) | 1 Ethernet/USB box | Separate radios & channels; Ethernet/PoE placement; no USB passthrough (great for VMs) | New hardware to buy; separate box web UI & firmware |
| **Zigbee-Only (Stock EmberZNet)** | 1x Connect ZBT-2 (stock firmware) | **Official Nabu Casa support**; lowest p95 tail latency (`~61–75 ms`) with zero Thread airtime contention | **No Thread / Matter** on the stick (requires a second stick or separate Thread Border Router) |

> **Key takeaway:** Already own a ZBT-2, can share one 2.4 GHz channel, and want both Thread and Zigbee without host `cpcd` daemons? **Open-MultiPAN** gives you independent restarts and 100% Zigbee command reliability on one stick. Want official set-and-forget support, separate channels, or isolated failure domains? A **two-dongle setup** (or **dual-radio PoE box** for VMs) is the safer pick.

## Real-World Performance Benchmark (`v1.0.0`)

Measured on a **Home Assistant Connect ZBT-2** (`EFR32MG24` + `ESP32-S3`) on Raspberry Pi 5 over **3 rounds (108 Zigbee transactions per stack on Channel 15)**: 36x `Router A` 1-hop unicast On/Off + readback, 36x `Router B` 1-hop unicast On/Off + readback, 24x `Dimmer burst` 8-step `MoveToLevel` @ 120 ms spacing, and 12x `Groupcast` 2-member group On/Off + readback.

- **Reliability:** **108/108 (100.0%)** Zigbee delivery even while running a live **17-neighbor Thread router** on the same antenna.
- **Responsiveness:** **610 ms** warm startup and **`34.5–60.1 ms` median (`p50`)** single-hop unicast latency – matching the snappy feel of stock single-protocol firmware.
- **Honest trade-off:** Shared-channel Thread airtime raises **p95 tail latency** (`109–151 ms` vs. `61–75 ms` on stock Zigbee-only EmberZNet), which is the expected cost of sharing one 2.4 GHz radio.

| Stack / Mode | Startup | Reliability | Router A (W1)<br>mean (`p50` / `p95`) | Router B (W2)<br>mean (`p50` / `p95`) | Dimmer burst (W3)<br>mean (`p50` / `p95`) | Groupcast (W4)<br>mean (`p50` / `p95`) |
| :--- | ---: | :---: | ---: | ---: | ---: | ---: |
| **Baseline: Stock EmberZNet 7.5.1.0** *(Zigbee-only)* | 9,521 ms | **108/108 (100.0%)** | 53.0 ms (`51.0` / `62.7`) | 52.7 ms (`51.4` / `60.5`) | 51.2 ms (`49.0` / `63.1`) | 60.7 ms (`57.8` / `74.9`) |
| **Open-MultiPAN `v1.0.0` (Mode 4)** *(ESP32-S3 + live Thread router, 17 neighbors)* | **610 ms\*** | **108/108 (100.0%)** | 77.1 ms (`60.1` / `149.0`) | **46.0 ms** (`34.5` / `109.2`) | 78.3 ms (`56.8` / `151.1`) | 92.3 ms (`83.2` / `138.9`) |
| `open-znp` Mode 1 *(MG24 direct RAIL, Zigbee-only)* | 3,586 ms | 108/108 (100.0%) | 38.1 ms (`37.0` / `44.9`) | 36.8 ms (`36.0` / `43.6`) | 35.4 ms (`32.5` / `52.1`) | 48.9 ms (`38.2` / `89.6`) |
| `open-znp` Mode 2 *(ESP32-S3, Zigbee-only)* | 4,303 ms | 108/108 (100.0%) | 75.1 ms (`58.6` / `150.0`) | 130.3 ms (`49.9` / `87.8`) | 63.7 ms (`44.7` / `121.0`) | 76.9 ms (`68.4` / `121.8`) |
| `open-znp` Mode 3 *(Host Pi 5 over stock OT RCP 2.7.2.0, Zigbee-only)* | 844 ms | 108/108 (100.0%) | 88.8 ms (`69.7` / `158.7`) | 48.2 ms (`47.5` / `56.9`) | 73.9 ms (`58.9` / `145.5`) | 87.3 ms (`61.2` / `159.9`) |

> \* **Mode 4 methodology note:** Mode 4 waited **20 s after OTBR promoted to `router`** (so initial Thread MLE and Matter IPv6 sync settled) and ran with `--no-restore` using warm NVS/routes directly after Mode 2.

## How to Try It (3 Steps)

1. **Align channels & back up:** Make sure Thread and Zigbee share one 2.4 GHz channel ([Channel Alignment Guide](docs/CHANNEL_ALIGNMENT.md#which-one-should-i-move-which-is-easier)), then [back up your networks](docs/BACKUP_AND_RESTORE.md#step-1--take-a-full-home-assistant-backup-2-minutes) (3 minutes).
2. **Flash & connect:** Use the **[Web Flasher](https://gregoreesmaa.github.io/open-multipan/)** (recommended – desktop Chrome/Edge, zero installs), or `python3 scripts/zbt2_flash.py install` (headless Linux, SSH, Firefox/Safari) / [manual commands](docs/QUICKSTART_HOME_ASSISTANT.md#step-3--install-firmware-on-your-zbt-2), then follow [Steps 4–6 of the Quickstart Guide](docs/QUICKSTART_HOME_ASSISTANT.md#step-4--connect-thread-if00) to connect Thread and ZHA (or Zigbee2MQTT).
3. **Verify – or revert anytime:** Run the [2-minute check](docs/QUICKSTART_HOME_ASSISTANT.md#step-6--2-minute-check), or return to official Nabu Casa firmware anytime with [Revert to Stock](docs/REVERT_TO_STOCK.md).

## Good to Know

- **Shared radio & 2.4 GHz channel:** Thread and Zigbee share one radio and channel – moving one to match usually takes a few minutes (if an Apple/Google hub locks Thread's channel, move Zigbee instead; see the [Channel Alignment Guide](docs/CHANNEL_ALIGNMENT.md)).
- **Reversible in under a minute (one caveat):** Usually done in software without opening the stick; if power fails mid-way through the first-time install, you may need to open the case and press the internal recovery button.
- **Upgrading without re-pairing:** Use the Web Flasher's **Upgrade** or `python3 scripts/zbt2_flash.py upgrade` to update newer releases while automatically keeping your paired Zigbee devices.
- **Unofficial & experimental:** Unofficial, community-maintained software provided AS-IS (no commercial support or warranty), not affiliated with Nabu Casa, uncertified by CSA or Thread Group, and voids FCC/CE radio certification (with ZBT-2's `+4.16 dBi` antenna, you are responsible for complying with local 2.4 GHz TX-power limits) – revert to official firmware before asking Nabu Casa for support.

## Build & Test from Source

```bash
git clone https://github.com/gregoreesmaa/open-multipan.git && cd open-multipan
cargo test --workspace
bash scripts/run_all_tests.sh --fast
```

## Guides & Docs

- **User guides:** [Quickstart](docs/QUICKSTART_HOME_ASSISTANT.md) · **[Channel Alignment](docs/CHANNEL_ALIGNMENT.md)** · [Backup & Restore](docs/BACKUP_AND_RESTORE.md) · [Revert to Stock](docs/REVERT_TO_STOCK.md) · [Troubleshooting](docs/TROUBLESHOOTING.md) · [Changelog](CHANGELOG.md)
- **Developer & hardware:** [Architecture](ARCHITECTURE.md) · [Testing](docs/TESTING.md) · [Hardware Reference](docs/ZBT2_HARDWARE_REFERENCE.md) · [Board Guide](docs/ZBT2_MIGRATION_AND_BSP_GUIDE.md) · [Legal & Compliance](docs/LEGAL_AND_COMPLIANCE.md) · [Spec Index](docs/SPEC_INDEX.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)
- **Zigbee stack (`v1.0.0`):** The open-source Rust/C Zigbee 3.0 coordinator stack running on USB port 2 lives in [gregoreesmaa/open-znp](https://github.com/gregoreesmaa/open-znp) (built for ZBT-2 ESP32-S3 with `profile-zbt2-esp32s3`, `aes-hw-esp32s3`, and `crc-small-table` feature flags).

## License

Source code is dual-licensed under **MIT** ([LICENSE-MIT](LICENSE-MIT)) or **Apache-2.0** ([LICENSE-APACHE](LICENSE-APACHE)), at your option, except for two Apache-2.0-only derived files listed in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md). See [NOTICE](NOTICE) and [docs/LEGAL_AND_COMPLIANCE.md](docs/LEGAL_AND_COMPLIANCE.md) for commercial adoption, attribution, and binary boundary details.

Prebuilt firmware downloads include radio software from Silicon Labs – see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual-licensed as above, without any additional terms or conditions (except modifications to the two Apache-2.0-only derived files listed in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md), which remain under Apache-2.0).
