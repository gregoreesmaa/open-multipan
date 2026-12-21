# Third-Party Licenses & Attributions

This document clarifies the licensing boundary between **Open-MultiPAN's own source code** and **prebuilt firmware binaries** distributed via GitHub Releases, and provides attribution to the upstream projects that make this work possible. See also [NOTICE](NOTICE) and [docs/LEGAL_AND_COMPLIANCE.md](docs/LEGAL_AND_COMPLIANCE.md).

---

## 1. Open-MultiPAN Source Code (Dual-Licensed MIT / Apache-2.0)

All original Rust crates (`crates/*`), C shims (`firmware/*`), scripts (`scripts/*`), udev rules (`udev/*`), and documentation in this repository are dual-licensed under either:

- **MIT License** ([LICENSE-MIT](LICENSE-MIT))
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))

at your option, **except** the following files derived from Apache-2.0 upstream sources, which are licensed under **Apache-2.0 only** (not MIT):

- `firmware/zbt2-stock-multipan/esp32s3/main/usb_uart_bridge_main.c`
- `firmware/zbt2-stock-multipan/efr32mg24/zbt2_openthread_rcp_multipan.yaml`

Workspace Rust dependencies are limited to well-vetted `#![no_std]` crates:

- `aes`, `zeroize`, `zigbee-host`, and `ieee802154-core` ([`gregoreesmaa/open-znp`](https://github.com/gregoreesmaa/open-znp)): dual-licensed under **MIT / Apache-2.0**
- `subtle`: **BSD-3-Clause**
- `generic-array`: **MIT**

---

## 2. Prebuilt EFR32MG24 Firmware Binaries (`open_multipan_zbt2.gbl`)

Prebuilt `.gbl` binaries for the Silicon Labs `EFR32MG24A420F1536IM40` radio SoC are statically linked against the **Silicon Labs Simplicity SDK** (`simplicity_sdk_2026.6.1`) and **Silicon Labs RAIL (`librail`)**.

- **License:** **Silicon Labs Master Software License Agreement (MSLA)** (proprietary / restricted redistribution; no sublicensing permitted).
- **Hardware Restriction:** Under the Silicon Labs MSLA, Simplicity SDK and RAIL object code included in `open_multipan_zbt2.gbl` is **licensed solely for execution on genuine Silicon Labs EFR32 hardware** (such as the EFR32MG24 inside the Home Assistant Connect ZBT-2).
- **No Sublicensing / Important Distinction:** The MIT / Apache-2.0 licenses in this repository apply **only** to Open-MultiPAN's source code – they do **not** re-license or sublicense Silicon Labs Simplicity SDK or `librail` binaries in `.gbl` releases.
- Silicon Labs MSLA text: <https://www.silabs.com/about-us/legal/master-software-license-agreement>

---

## 3. Prebuilt ESP32-S3 Bridge Binaries (`zbt2_multipan_bridge_ncp*.bin` / `zbt2_multipan_bridge_merged.bin` / `zbt2_multipan_bridge.bin`)

Prebuilt `.bin` binaries for the Espressif `ESP32-S3` dual-CDC USB bridge (including the onboard Zigbee 3.0 NCP images linking `zigbee-host v0.2.5`) are built with **ESP-IDF v5.4.1** and **TinyUSB**:

| Component | Upstream Repository | License |
| :--- | :--- | :--- |
| **ESP-IDF (`v5.4.1`)** | <https://github.com/espressif/esp-idf> | **Apache License 2.0** (with third-party components under MIT / BSD / Apache-2.0; see ESP-IDF `LICENSE`) |
| **`espressif/esp_tinyusb` (`1.7.6~2`)** | <https://github.com/espressif/esp-usb> | **Apache License 2.0** |
| **TinyUSB** | <https://github.com/hathach/tinyusb> | **MIT License** |
| **FreeRTOS** (bundled in ESP-IDF) | <https://github.com/FreeRTOS/FreeRTOS-Kernel> | **MIT License** |

---

## 4. Web Flasher & Build Tooling

| Component | Upstream / Publisher | License |
| :--- | :--- | :--- |
| **`esptool-js@0.7.1`** | Espressif Systems (<https://github.com/espressif/esptool-js>) | **Apache-2.0** (runtime deps: `esp-flasher-stub` Apache-2.0 / MIT, `pako` MIT / Zlib, `atob-lite` MIT / Apache-2.0) |
| **`pygbl`** | <https://github.com/NabuCasa/pygbl> | **Apache-2.0** |

---

## 5. Upstream Projects & Hardware/Ecosystem Attributions

Open-MultiPAN is an **unofficial community project** and is **not affiliated with, endorsed by, or supported by Nabu Casa, Inc., Silicon Labs, Espressif, or the Zigbee2MQTT / zigbee-on-host maintainers**. We gratefully acknowledge the following upstream projects and open-source work:

- **Nabu Casa, Inc.:**
  - [`NabuCasa/silabs-firmware-builder`](https://github.com/NabuCasa/silabs-firmware-builder) – ZBT-2 hardware manifests, SDK patches, and Docker build toolchain (`ghcr.io/nabucasa/silabs-firmware-builder`).
  - [`NabuCasa/zwave-esp-bridge`](https://github.com/NabuCasa/zwave-esp-bridge) – Reference ESP32-S3 bridge pinout and `150 → 300 → 1200` magic baudrate bootloader recovery protocol (`puddly/zbt2-final`).
  - [`NabuCasa/universal-silabs-flasher`](https://github.com/NabuCasa/universal-silabs-flasher) – Safe XMODEM-CRC `.gbl` flashing over the EFR32 Gecko Bootloader.
- **Nerivec – `zigbee-on-host` (`zoh`) & `zigbee-herdsman`:**
  - [`Nerivec/zigbee-on-host`](https://github.com/Nerivec/zigbee-on-host) – Host-side Zigbee 3.0 stack over Spinel/IEEE 802.15.4 RCP, enabling stock Zigbee2MQTT (`adapter: zoh`) to run directly on CDC 1 (`IID 1`).
  - Please note `Nerivec/zigbee-on-host`'s `AI_POLICY.md` requires 100% human-authored issues and PRs – see [CONTRIBUTING.md](CONTRIBUTING.md#upstream-etiquette).
- **OpenThread (`openthread/ot-br-posix` & `openthread/openthread`):**
  - BSD-3-Clause; Spinel protocol specification and stock `otbr-agent` running on CDC 0 (`IID 0`).
- **Koenkk – Zigbee2MQTT:**
  - [`Koenkk/zigbee2mqtt`](https://github.com/Koenkk/zigbee2mqtt) (GPL-3.0); host Zigbee coordinator consumer (`adapter: zstack` / `adapter: zoh`).

---

## 6. Trademarks

*Home Assistant* and *Home Assistant Connect ZBT-2* are trademarks of Nabu Casa, Inc. *Zigbee* and *Matter* are trademarks of the Connectivity Standards Alliance (CSA), and *Thread* is a trademark of the Thread Group, Inc. All third-party trademarks are referenced solely for nominative compatibility identification; Open-MultiPAN is not certified by or affiliated with Nabu Casa, CSA, or the Thread Group.
