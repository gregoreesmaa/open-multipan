# Clean-Room Specification Index & Provenance Matrix

This document records the public technical specifications used to author **Open-MultiPAN** in a clean-room process and maps every source directory in this repository to its provenance and license boundary.

## 1. Public Specifications Referenced (Clean-Room Inputs)

All original Rust crates (`crates/*`), protocol parsers, radio schedulers, and hardware shims were implemented strictly from publicly available specifications and documentation:

| Domain | Public Specification / Standard | Scope in Open-MultiPAN |
| :--- | :--- | :--- |
| **PHY / MAC** | IEEE Std 802.15.4-2015 & 802.15.4-2020 (2.4 GHz O-QPSK) | Frame format (FCF, addressing, Frame Pending, IE), 192 us SIFS `aTurnaroundTime`, Imm-Ack / Enh-Ack, CSMA-CA, FCS-16, CCM* auxiliary security header |
| **Cryptography** | NIST FIPS-197 (AES-128) & NIST SP 800-38C (CCM) / IEEE 802.15.4 Annex C | AES-128-CCM* authenticated encryption, MIC verification, nonce layout, and Annex C test vectors (via `ieee802154-core`) |
| **Host-RCP Protocol** | OpenThread Spinel Protocol Specification (IETF `draft-rquattle-spinel-unified`) | HDLC-Lite framing (RFC 1662 CRC-16/CCITT), Spinel IID (`0..3`) multiplexing, `CMD_RESET`, `PROP_STREAM_RAW`, `PROP_PHY_*`, `PROP_MAC_*` |
| **Thread 1.2+ / 1.3** | Thread Group Public Specification (CSL & Link Metrics) | CSL IE phase/period injection on Enh-Ack, Thread 1.2+ Link Metrics Vendor Header IE, `otbr-agent` RCP interoperability |
| **Zigbee 3.0 / ZNP** | CSA Zigbee Pro, Base Device Behavior (BDB), ZCL, and public TI Z-Stack Monitor & Test (MT/ZNP) wire docs | Onboard Zigbee 3.0 NCP integration (`zigbee-host` / `zigbee-ncp`), ZHA (`zigpy-znp`) & Zigbee2MQTT (`zstack` / `zoh`) compatibility |
| **EFR32MG24 Hardware** | Silicon Labs EFR32MG24 Reference Manual, RAIL 2.x API Reference, Gecko Bootloader UG489 | `rail_hal_shim.c` public API calls (`RAIL_*`, `sli_aes_crypt_ecb_radio`), XMODEM-CRC `.gbl` flashing |
| **ESP32-S3 Hardware** | Espressif ESP32-S3 Technical Reference Manual, ESP-IDF v5.4.1 API docs, TinyUSB CDC-ACM API | Dual-CDC USB bridge, UART DMA, `150 -> 300 -> 1200` bootloader recovery protocol, 8 MB dual-OTA partition layout |
| **RF Regulatory** | FCC 47 CFR Part 15.247, ETSI EN 300 328, ISED RSS-247 | `+5 dBm` conducted boot default (`+9.16 dBm` EIRP on `+4.16 dBi` ZBT-2 dipole), `+10 dBm` Ch 11-25 ceiling, `0 dBm` Ch 26 band-edge clamp |

## 2. Source / Derived / HAL-Shim Provenance Matrix

| Path / Component | Category | License | Provenance & Notes |
| :--- | :--- | :--- | :--- |
| `crates/multipan-rcp/` | Clean-room original Rust (`no_std`) | `MIT OR Apache-2.0` | Original Multi-PAN RCP scheduler, `SourceMatchTable<256>`, `TxArbiter`, Spinel handler, `RadioHal` trait |
| `crates/esp32s3-bridge/` | Clean-room original Rust (`no_std`, zero-dep) | `MIT OR Apache-2.0` | Original lock-free `SpscRing`, HDLC-Lite mux, dual-core `DualCdcBridge` |
| `crates/virtual-rf-sim/` | Clean-room original Rust (`std`) | `MIT OR Apache-2.0` | Original deterministic 2.4 GHz virtual RF simulator, scenarios, and benchmarks |
| `firmware/efr32mg24-rail-shim/` | Clean-room HAL shim (Rust + C99) | `MIT OR Apache-2.0` | Calls public Silicon Labs RAIL 2.x / `sli_protocol_crypto` headers; contains zero copied Silicon Labs SDK code |
| `firmware/zbt2-stock-multipan/esp32s3/main/{spinel_iid_mux,cmd_mode_parser,bridge_ctrl_fsm,zigbee_ncp_task}.{c,h}` | Clean-room C99 firmware modules | `MIT OR Apache-2.0` | Original Multi-IID Spinel mux, command-mode parser, control FSM, and onboard NCP task |
| `firmware/zbt2-stock-multipan/esp32s3/main/usb_uart_bridge_main.c` | **Upstream-derived C** | **`Apache-2.0` only** | Derived from Espressif USB-UART bridge example & `NabuCasa/zwave-esp-bridge` (`NOTICE OF MODIFICATION` in file header) |
| `firmware/zbt2-stock-multipan/efr32mg24/zbt2_openthread_rcp_multipan.yaml` | **Upstream-derived manifest** | **`Apache-2.0` only** | Derived from `NabuCasa/silabs-firmware-builder` ZBT-2 manifest |
| `scripts/*`, `web/*`, `udev/*`, `docker/*`, `docs/*` | Clean-room tooling & docs | `MIT OR Apache-2.0` | Original CLI flasher, Web Flasher UI, hardware invariant gate, license gate, udev rules, documentation |
| `gregoreesmaa/zigbee-host` (`ieee802154-core`, `zigbee-host`, `zigbee-znp`, `zigbee-ncp`) | External pinned Rust crates | `MIT OR Apache-2.0` | Clean-room sibling repository pinned by exact 40-char commit SHA in `Cargo.toml` |
| Silicon Labs Simplicity SDK (`2026.6.1`) & `librail` | Binary-link-only external SDK | **Silicon Labs MSLA** | Not vendored in git; linked only inside `ghcr.io/nabucasa/silabs-firmware-builder` during `.gbl` release builds |
| Espressif ESP-IDF (`v5.4.1`), `esp_tinyusb` (`1.7.6~2`), TinyUSB, FreeRTOS | Binary-link-only external SDK | `Apache-2.0` / `MIT` | Not vendored in git; linked inside `espressif/idf:v5.4.1` Docker container during ESP32-S3 builds |

See [CONTRIBUTING.md](../CONTRIBUTING.md#clean-room-policy) for contributor clean-room rules and [docs/LEGAL_AND_COMPLIANCE.md](LEGAL_AND_COMPLIANCE.md) for adoption guidance.
