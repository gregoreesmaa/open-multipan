# Changelog

All notable changes to **Open-MultiPAN** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- `docs/TROUBLESHOOTING.md`: Scannable troubleshooting & FAQ guide for ZBT-2 setups (interface binding, Pi 5 USB 3.0 EMI, `303a:0009` watchdog reset, channel alignment & micro-hopping, ModemManager udev rules, `esptool` v5 vs v4 CLI, Z2M `zoh` vs `zstack`/ZHA `znp`, and bug-report diagnostics).
- `scripts/zbt2_enter_bootloader.py`: Cross-platform Python 3 helper for ZBT-2 ESP32-S3 command mode (`150 → 300 → 1200` baud sequence) supporting MG24 bootloader (`bz`), ESP32-S3 ROM Download Mode (`be`), live bridge telemetry (`stats` with text/JSON output), and hardware-free `--self-test`.

---

## [0.1.0] - 2026-12-20

First production-validated release of Open-MultiPAN for the **Nabu Casa Connect ZBT-2** (EFR32MG24 + ESP32-S3 dual-CDC hardware), running concurrent **Thread (OTBR)** and **Zigbee 3.0 (ZHA / Zigbee2MQTT)** on a single stick with zero host-side daemon wrappers.

### Added
- **Onboard ESP32-S3 Zigbee 3.0 NCP (`zigbee-host v0.2.4` / `84e9ec4`)**:
  - Full Zigbee 3.0 coordinator stack embedded directly on the ZBT-2's ESP32-S3 (`-DZBT2_ZIGBEE_NCP=1`), exposing a standard TI ZNP / Z-Stack interface on USB CDC-ACM 1 (`if02`).
  - Dual-client compatibility: works out of the box with **Home Assistant ZHA** (`radio_type: znp`) and **Zigbee2MQTT** (`adapter: zstack`), while preserving raw Spinel IID 1 passthrough for host-mode `zoh` (via the separate passthrough build `zbt2_multipan_bridge_merged.bin`).
  - Hardware AES-128-CCM* one-shot acceleration and ZNP TX batching on ESP32-S3.
  - Persistent coordinator NVS state (`0x9000` partition preserved across OTA updates) and live NVS health telemetry (`nvs_writes`, `nvs_max_write_us`).
- **Dual-OTA-Ready 8 MB Partition Layout**:
  - Dedicated `otadata` (`0x29000`), `ota_0` (`0x30000`), and `ota_1` (`0x230000`) slots with the `esp_ota_mark_app_valid_cancel_rollback()` boot-confirm hook (note: standard `esptool` USB upgrades overwrite `ota_0` in place).
- **Bounded Opportunistic Micro-Hopping (EFR32MG24)**:
  - Supports transient off-channel scans (`ot-ctl scan` / `ot-ctl scan energy` and Zigbee `touchlink/scan`) on a shared steady-state home channel with strict timing bounds (`12 ms` listen window, `20 ms` hard ceiling, `150 ms` cooldown) and immediate preemption for Thread CSL windows and `thread_high` frames.
- **Thread 1.2+ Link Metrics & Live 16-Channel Energy Scan**:
  - Enh-Ack Vendor Header IE support for Thread 1.2+ Link Metrics.
  - Live `ot-ctl scan energy` ED scan across IEEE 802.15.4 Channels 11–26.
- **Soft-Recoverable `150 → 300 → 1200` Escape Hatch**:
  - Untouched MG24 Gecko Bootloader plus a software escape hatch in the ESP32-S3 bridge (`150 → 300 → 1200` baud sequence on `if00` while the bridge firmware is running):
    - `bz`: Enter EFR32MG24 Gecko Bootloader (XMODEM-CRC `.gbl` flashing)
    - `be`: Enter ESP32-S3 USB-OTG ROM Download Mode (`303a:0009` for `esptool --after watchdog-reset`)
    - `s` / `i`: Live bridge health counters and firmware version
    - `rz` / `re` / `x`: Clean MG24 reboot, ESP32-S3 reboot, or command-mode exit
- **Verification & Tooling**:
  - `scripts/zbt2_canary_check.py`: Tier 3 soak/canary CSV evaluator and `--live-otbr` post-update Go/No-Go verifier.
  - `udev/70-open-multipan-zbt2.rules`: ModemManager ignore rules, USB autosuspend disable, and stable `/dev/open-multipan-thread` + `/dev/open-multipan-zigbee` symlinks.

### Fixed
- **OTBR 3.5.0 Forward-Compatibility Hardening**:
  - Gated USB CDC TX on `tud_cdc_n_ready()` instead of `tud_cdc_n_connected()` (`DTR == 1`), resolving boot stalls caused by HA OTBR 3.5.0's `serialx`/`aiospinel` migration script clearing DTR/RTS before sending Spinel `CMD_RESET`.
  - Added `SW_AES_CACHE` zero-ISR-blackout host TX path on the EFR32MG24 to eliminate radio ISR starvation under heavy concurrent Thread/Zigbee load.
  - Hardened USB replug / unmount handling (`bridge_ctrl_on_umount`) to flush stale USB TX buffers and reset Spinel IID state cleanly.

[Unreleased]: https://github.com/gregoreesmaa/open-multipan/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/gregoreesmaa/open-multipan/releases/tag/v0.1.0
