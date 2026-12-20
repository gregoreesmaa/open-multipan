# Open-MultiPAN

[![Release](https://img.shields.io/badge/release-v0.1.0-blue)](https://github.com/gregoreesmaa/open-multipan/releases/tag/v0.1.0)
[![CI](https://github.com/gregoreesmaa/open-multipan/actions/workflows/ci.yml/badge.svg)](https://github.com/gregoreesmaa/open-multipan/actions/workflows/ci.yml)
[![Firmware Build](https://github.com/gregoreesmaa/open-multipan/actions/workflows/firmware-build.yml/badge.svg)](https://github.com/gregoreesmaa/open-multipan/actions/workflows/firmware-build.yml)
[![Hardware](https://img.shields.io/badge/hardware-Connect%20ZBT--2-teal)](#compatibility-matrix)
[![License](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0%20%7C%20.gbl%3A%20Silabs%20MSLA-orange)](#license)

Run stock **Thread (OpenThread Border Router)** and **Zigbee 3.0 (Home Assistant ZHA or Zigbee2MQTT)** simultaneously on a single **Home Assistant Connect ZBT-2** — no `cpcd` daemon, no custom HA add-ons. Proven live on ZBT-2 silicon across **76 aggregate devices** (`0.16%` CCA fail, `99.89%–99.92%` Thread MAC ACK, `0` RCP resets) with a **`< 60 s`** soft-recoverable revert to official stock firmware.

---

## Architecture at a Glance

```mermaid
flowchart LR
    OTBR["Stock HA OTBR<br/>(Thread, if00 / IID 0)"]
    ZIG["Stock HA ZHA (znp)<br/>or Z2M (zstack / zoh)<br/>(Zigbee, if02 / IID 1)"]
    ESP["ESP32-S3 Bridge<br/>Dual USB CDC-ACM +<br/>Onboard zigbee-ncp"]
    MG24["EFR32MG24 RCP (no_std Rust)<br/>Same-Ch + Micro-Hopping<br/>Shared 2.4 GHz Radio"]
    OTBR <-->|"USB CDC 0"| ESP
    ZIG <-->|"USB CDC 1"| ESP
    ESP <-->|"460,800 bps HDLC-Lite"| MG24
```

See **[ARCHITECTURE.md](ARCHITECTURE.md)** for the full crate map, Spinel/HDLC wire contracts, `< 192 µs` `BCMATCH` Enh-Ack budget, live `StormShaper` burst-coalescing proof, empirical scaling limits, and comparison against Nabu Casa's deprecated legacy MultiPAN.

---

## Compatibility Matrix

| Component / Scenario | Status | Interface & Notes |
| :--- | :---: | :--- |
| **Connect ZBT-2** (EFR32MG24 + ESP32-S3) | **Supported** | Dual USB CDC-ACM (`303a:831a`), `v0.1.0`, Gecko Bootloader untouched |
| **Stock HA OTBR** (`3.5.0+`) | **Supported** | `...-if00` (`IID 0`, `460800` bps); dynamic home channel (`11..=26`) + micro-hop `ot-ctl scan` |
| **Home Assistant ZHA** (`radio_type: znp`) | **Recommended** | `...-if02` via onboard ESP32-S3 `zigbee-ncp` (`zigpy-znp`, zero-re-pair `reuse_settings`) |
| **Zigbee2MQTT 2.x** (`adapter: zstack` / `zoh`) | **Supported** | `...-if02` (`zstack` onboard NCP, or `zoh` Spinel `IID 1`) |
| **Other 802.15.4 sticks** (ZBT-1, Sonoff, SLZB-06) | **Unsupported** | Different MCU/USB bridge hardware; no prebuilt binaries |
| **Continuous cross-channel** MultiPAN | **Unsupported** | Single-synthesizer physics; same-channel steady-state only (micro-hopping is scan-only) |

---

## Get Started in 3 Steps

1. **Back up & grab `v0.1.0`:** Export your Thread dataset and Zigbee coordinator backup, then download `open_multipan_zbt2.gbl` (MG24) and `zbt2_multipan_bridge_ncp_merged.bin` (ESP32-S3 for ZHA / Z2M `zstack`, or `zbt2_multipan_bridge_merged.bin` for Z2M `zoh`) from the **[v0.1.0 Release](https://github.com/gregoreesmaa/open-multipan/releases/tag/v0.1.0)**.
2. **Flash MG24 → ESP32-S3 & configure HA:** Follow **[docs/QUICKSTART_HOME_ASSISTANT.md](docs/QUICKSTART_HOME_ASSISTANT.md)** to flash both chips in order, bind stock OTBR to `...-if00`, and bind stock ZHA (`radio_type: znp`) or Z2M (`adapter: zstack`/`zoh`) to `...-if02`.
3. **Verify or revert in `< 60 s`:** Run the 5-minute verification checklist — or return to official Nabu Casa stock firmware anytime via **[docs/REVERT_TO_STOCK.md](docs/REVERT_TO_STOCK.md)**.

*Developers:* Run `cargo test --workspace` or `bash scripts/run_all_tests.sh --fast` (815 Rust + 45 RAIL tests, 12 virtual-RF stress scenarios, micro-benchmarks, and live Docker E2E — see **[docs/TESTING.md](docs/TESTING.md)**).

---

## Honest Caveats

- **Same-channel steady-state only:** Thread and Zigbee share one dynamic home channel (`11..=26`); bounded micro-hopping is strictly for brief transient `ot-ctl scan` and Touchlink. Use two physical radios for continuous cross-channel setups, sustained `>= 5%` CCA fail, or heavy 2.4 GHz Wi-Fi overlap.
- **Soft-recoverable (`< 60 s`) while ESP32-S3 boots:** Stock revert requires no case opening while the ESP32-S3 bridge is running (untouched MG24 Gecko Bootloader + `150 → 300 → 1200` escape hatch); flashing ESP32-S3 address `0x0` carries standard physical BOOT-pin fallback risk if interrupted mid-write.
- **USB upgrade notes:** USB `esptool` upgrades overwrite `ota_0` in place — use the NVS-preserving upgrade offsets in **[docs/QUICKSTART_HOME_ASSISTANT.md](docs/QUICKSTART_HOME_ASSISTANT.md)** so you keep your Zigbee network keys (automatic A/B rollback applies to future OTA writes to `ota_1`).
- **Unofficial experimental firmware & RF compliance:** Not affiliated with Nabu Casa; flashing custom radio firmware **voids manufacturer FCC/CE certification** (`FCC ID: 2A8ZE04`). Always revert to stock before opening Nabu Casa support tickets.

---

## Documentation Index

| Document | Covers |
| :--- | :--- |
| **[docs/QUICKSTART_HOME_ASSISTANT.md](docs/QUICKSTART_HOME_ASSISTANT.md)** | 5-minute backup, two-phase flash, OTBR + ZHA (`znp`) / Z2M (`zstack`/`zoh`) setup, and verification |
| **[docs/REVERT_TO_STOCK.md](docs/REVERT_TO_STOCK.md)** | `< 60 s` revert to official Nabu Casa stock ZBT-2 firmware and recovery escape hatch |
| **[docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md)** | Flashing, USB port, OTBR/ZHA/Z2M, and 2.4 GHz RF coexistence diagnostics & fixes |
| **[ARCHITECTURE.md](ARCHITECTURE.md)** | Crate map, Spinel/HDLC wire contracts, `BCMATCH` Enh-Ack, `StormShaper` proof, scaling limits, legacy MultiPAN diff |
| **[docs/TESTING.md](docs/TESTING.md)** | 5-tier test pyramid, live ZBT-2 silicon proof, 12 virtual-RF scenarios, micro-benchmarks, Docker E2E CLI |
| **[docs/ZBT2_HARDWARE_REFERENCE.md](docs/ZBT2_HARDWARE_REFERENCE.md)** | Verified ZBT-2 pinout, UART/bootloader recovery protocol, and Simplicity SDK patches |
| **[docs/ZBT2_MIGRATION_AND_BSP_GUIDE.md](docs/ZBT2_MIGRATION_AND_BSP_GUIDE.md)** | Bare-metal BSP bring-up, HAOS udev rules, 48-hour canary gates, and 12 safety boundaries |
| **[docs/DEEP_AUDIT_30_RESOLUTIONS.md](docs/DEEP_AUDIT_30_RESOLUTIONS.md)** | 30-item deep shortcoming audit and resolution matrix |
| **[CHANGELOG.md](CHANGELOG.md)** | Release history, firmware binary sizes, SHA-256 checksums, and upgrade notes |
| **[CONTRIBUTING.md](CONTRIBUTING.md)** | Test/benchmark gates, upstream etiquette, and `RadioHal` porting roadmap |
| **[SECURITY.md](SECURITY.md)** | Vulnerability reporting, supported firmware branches, and `unsafe`/crypto invariants |
| **[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)** | Source vs. prebuilt binary licensing (MIT/Apache-2.0, Silicon Labs MSLA, ESP-IDF, TinyUSB) |

---

## License

Source code in this repository is dual-licensed under **Apache-2.0** ([LICENSE-APACHE](LICENSE-APACHE)) or **MIT** ([LICENSE-MIT](LICENSE-MIT)), at your option.
Prebuilt GitHub Release `.gbl` binaries link Silicon Labs Simplicity SDK / RAIL under the proprietary **Silicon Labs MSLA** (not MIT/Apache-2.0).
See [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) for full details and upstream attributions.
