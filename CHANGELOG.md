# Changelog

All notable changes to **Open-MultiPAN** are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

---

## [1.0.1] - 2026-12-22

### Highlights
- **Upgraded `open-znp` to `v1.0.1` (`adfa7ec`):** Updates `ieee802154-core` and `zigbee-host` (and the embedded ESP32-S3 Zigbee 3.0 NCP) to `aes 0.9` / `cipher 0.5` across both the workspace and `efr32mg24-rail-shim`.
- **Documentation & benchmarks:** Added official Stock OpenThread RCP `2.7.2.0` Thread benchmark comparison and streamlined the README for ZBT-2 users.

---

## [1.0.0] - 2026-12-22

First stable release of **Open-MultiPAN** for the **Home Assistant Connect ZBT-2**, delivering simultaneous Thread (Matter) and Zigbee 3.0 on a single antenna with production-verified reliability.

### Highlights
- **Dual-protocol Thread + Zigbee on one Connect ZBT-2:** Stock Home Assistant OTBR on USB port 1 (`if00`) and stock ZHA (`radio_type: znp`) or Zigbee2MQTT (`adapter: zstack` / `zoh`) on USB port 2 (`if02`) with zero extra host add-ons and zero-re-pair migration.
- **Embedded `open-znp v1.0.0` on ESP32-S3:** Links the clean-room Rust Zigbee 3.0 coordinator stack ([`gregoreesmaa/open-znp`](https://github.com/gregoreesmaa/open-znp)) directly on the ZBT-2 ESP32-S3 with aligned feature flags (`profile-zbt2-esp32s3`, `aes-hw-esp32s3`, `crc-small-table`), hardware AES-128-CCM\*, and persistent NVS at `0x9000`.
- **IRAM hot paths, Core 0/1 split & arbiter hardening:** Dedicated ESP32-S3 Core 0/1 task separation (USB-OTG vs. UART/NCP) with IRAM-resident hot paths, hardened `TxArbiter` / `MultipanRcp` scheduling, parser fuzz regressions, and bounded micro-hopping.
- **Verified 3-round live ZBT-2 benchmark (`108/108`, 100.0%):** Achieved **108/108 (100.0%)** Zigbee transaction reliability across single-hop unicast, dimmer bursts, and groupcasts while running concurrently with a **17-neighbor live Thread router** (`610 ms` warm startup, `34.5–60.1 ms` median unicast; 20 s post-OTBR-router settle window).
- **Safe dual-OTA updates & `< 60 s` revert:** Dual-OTA 8 MB partition table (`otadata` + `ota_0` / `ota_1`) with automatic rollback, fail-closed Web Flasher and CLI SHA-256 verification, and software revert to stock Nabu Casa firmware.

---

## [0.1.1] - 2026-12-21

### Highlights
- **Browser Web Flasher & 1-command CLI:** Added the GitHub Pages Web Flasher (`web/`) with a guided 5-step install/upgrade/revert flow and [scripts/zbt2_flash.py](scripts/zbt2_flash.py) for one-command flashing over USB, complete with upgrade safety interlocks and baud-knock recovery.
- **Onboard Zigbee 3.0 NCP upgraded to `zigbee-host v0.2.5` (`3f36746`):** Hardens NV snapshot fail-closed behavior, key rotation persistence, `0xFE` wire isolation, and Trust Center policy, and enables compile-time `ZIGBEE_NCP_ESP32S3_HW_AES` signature checking in `zigbee_ncp_task.c`.
- **Firmware stability fixes:** Fixed a RAIL RX poll race in `efr32mg24-rail-shim`, fixed ESP32-S3 watchdog reset handling under sustained bursts, and hardened baud-knock and USB control FSM edge cases.
- **Security & CI supply-chain hardening:** Digest-pinned GitHub Actions and Docker base images, hardened Web Flasher and CLI artifact verification, and updated dependencies.
- **Guides & helpers:** Added plain-English [Troubleshooting & FAQ](docs/TROUBLESHOOTING.md), [Home Assistant Backup & Restore](docs/BACKUP_AND_RESTORE.md), and [Channel Alignment](docs/CHANNEL_ALIGNMENT.md) guides, plus [scripts/zbt2_enter_bootloader.py](scripts/zbt2_enter_bootloader.py) for bootloader entry and live health counters.

---

## [0.1.0] - 2026-12-20

First production-validated release of **Open-MultiPAN** for the **Nabu Casa Connect ZBT-2**.

### Highlights
- **Thread + Zigbee on one ZBT-2:** Run Home Assistant's OpenThread Border Router (OTBR) for Thread and ZHA or Zigbee2MQTT for Zigbee 3.0 simultaneously on a single stick – no extra host daemons required.
- **Safe updates & easy undo:** Dual-slot update-ready flash layout preserves your Zigbee network across updates, and you can revert to 100% official stock firmware over USB in under a minute.
- **Wireless diagnostics:** Live 16-channel energy scanning (`ot-ctl scan energy`), Thread 1.2+ link metrics, and safe brief off-channel scans without dropping your Thread network.
- **HA OTBR 3.5.0+ & stability fixes:** Eliminates boot stalls on recent Home Assistant OTBR releases, prevents radio lockups under heavy traffic, and recovers cleanly from USB replugs.
- **Linux udev & health-check tooling:** Includes [udev/70-open-multipan-zbt2.rules](udev/70-open-multipan-zbt2.rules) for stable port names/ModemManager protection and [scripts/zbt2_canary_check.py](scripts/zbt2_canary_check.py) for post-update verification.

<details>
<summary>Technical details</summary>

- **Onboard ESP32-S3 Zigbee 3.0 NCP (`zigbee-host v0.2.4` / `84e9ec4`):** Compiled with `-DZBT2_ZIGBEE_NCP=1`, exposing TI ZNP / Z-Stack on USB CDC-ACM 1 (`if02`) for ZHA (`radio_type: znp`) and Zigbee2MQTT (`adapter: zstack`), with hardware AES-128-CCM* acceleration, ZNP TX batching, and persistent NVS (`0x9000`). Raw Spinel IID 1 passthrough (`zoh`) remains available via `zbt2_multipan_bridge_merged.bin`.
- **Dual-OTA-ready 8 MB layout:** `otadata` (`0x29000`), `ota_0` (`0x30000`), and `ota_1` (`0x230000`) with `esp_ota_mark_app_valid_cancel_rollback()` boot confirmation (standard `esptool` USB upgrades write `ota_0` in place).
- **EFR32MG24 radio features:** Bounded opportunistic micro-hopping (`12 ms` listen, `20 ms` ceiling, `150 ms` cooldown, Thread CSL/`thread_high` preemption), Thread 1.2+ Link Metrics Enh-Ack Vendor Header IE, and live 16-channel ED scan.
- **Soft-recoverable `150 → 300 → 1200` escape hatch:** Untouched MG24 Gecko Bootloader plus ESP32-S3 command mode on `if00` (`bz`, `be`, `s`, `i`, `rz`, `re`, `x`).
- **OTBR 3.5.0+ & radio hardening:** Gated USB CDC TX on `tud_cdc_n_ready()` instead of `tud_cdc_n_connected()` (fixes `serialx`/`aiospinel` DTR-clear stalls), added `SW_AES_CACHE` zero-ISR-blackout host TX on MG24, and hardened `bridge_ctrl_on_umount` USB replug cleanup.

</details>

[Unreleased]: https://github.com/gregoreesmaa/open-multipan/compare/v1.0.1...HEAD
[1.0.1]: https://github.com/gregoreesmaa/open-multipan/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/gregoreesmaa/open-multipan/compare/v0.1.1...v1.0.0
[0.1.1]: https://github.com/gregoreesmaa/open-multipan/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/gregoreesmaa/open-multipan/releases/tag/v0.1.0
