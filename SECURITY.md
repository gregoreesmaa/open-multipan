# Security Policy

## Scope

Open-MultiPAN is a clean-room `#![no_std]` Rust firmware and protocol stack for simultaneous IEEE 802.15.4 Thread and Zigbee Multi-PAN on Connect ZBT-2 hardware (backed by a deterministic virtual-RF verification harness). Security-relevant mechanisms **implemented today** include:

- **AES-128-CCM\*** authenticated encryption, constant-time MIC verification, and nonce construction validated against FIPS-197 and IEEE 802.15.4 Annex C test vectors (`ieee802154-core`)
- **Well-vetted `#![no_std]` cryptographic primitives, unsafe-code boundaries & key zeroization**: `Aes128` wraps RustCrypto's `aes::Aes128Enc` (with hardware AES acceleration on shipped EFR32MG24 and ESP32-S3 targets), CCM\* tag verification uses `subtle::ConstantTimeEq`, and key material is scrubbed via `zeroize` on `Drop` and per-IID soft-reset (`multipan-rcp` scrubs per-IID keys on soft-reset). Unsafe-code policies per crate: `zigbee-host` and `zigbee-znp` enforce `#![forbid(unsafe_code)]`; `ieee802154-core` enforces `#![cfg_attr(not(any(feature = "aes-hw-esp32s3", feature = "aes-hw-ffi")), forbid(unsafe_code))]` (with `aes-hw-esp32s3` enabled in the shipped ESP32-S3 NCP binary); `zigbee-ncp` uses `#![cfg_attr(not(feature = "ffi"), forbid(unsafe_code))]` / `deny(unsafe_code)`; and `open-multipan`'s `multipan-rcp` and `esp32s3-bridge` enforce `#![deny(unsafe_op_in_unsafe_fn)]` alongside the C shims.
- **Zigbee 3.0 commissioning security** – Permit-Join timer enforcement, official BDB §10.1 Install-Code CRC-16 + AES-MMO-128 link-key derivation, full Trust Center Link Key (TCLK) exchange (`Request-Key`/`Transport-Key`/`Verify-Key`/`Confirm-Key`) with constant-time hash verification, and router-mediated `Update-Device` joining (`zigbee-host`)
- **Per-sender monotonic anti-replay & NV persistence** rejecting stale frame counters and `u32::MAX` counter exhaustion, with non-volatile `incoming_frame_counters` export/restore across coordinator restarts (`ieee802154-core`, `zigbee-host`)
- **Cross-IID reset and state isolation** across the split dual-core CDC bridge (`UsbCoreHalf`/`RadioCoreHalf`) and RCP (`esp32s3-bridge`, `multipan-rcp`)
- **`open-znp v1.0.0` coordinator & wire hardening** – fail-closed NV snapshot decoding, atomic key-rotation persistence, `0xFE` ZNP/Spinel wire isolation, and strict Trust Center policy enforcement (`zigbee-host`, `zigbee-ncp`)
- **ESP32-S3 stack & FFI hardening** – runtime stack-canary protection (`CONFIG_COMPILER_STACK_CHECK_MODE_NORM=y`) and compile-time `ZIGBEE_NCP_ESP32S3_HW_AES` signature checking across the C/Rust hardware-AES FFI boundary

> **Hardware & integration status (`v1.0.0` / `open-znp v1.0.0`):** EFR32MG24 silicon (`open_multipan_zbt2.gbl`, direct-MMIO `RADIOAES` via `sli_aes_crypt_ecb_radio`) and ESP32-S3 (`zbt2_multipan_bridge_ncp.bin` on a dual-OTA-ready 8 MB partition layout, `open-znp v1.0.0` onboard `zigbee-ncp` built with `profile-zbt2-esp32s3`, `aes-hw-esp32s3`, and `crc-small-table` for Home Assistant ZHA `radio_type: znp` and Zigbee2MQTT `adapter: zstack`, plus Spinel `adapter: zoh` mode) are live-verified on Connect ZBT-2 hardware alongside stock HA OTBR `3.5.0`, Home Assistant ZHA, and Zigbee2MQTT `2.14.4` (`108/108` Zigbee benchmark transactions alongside 17 live Thread neighbors). Historical `v0.1.0` (`5a1bfd1`) multi-day ZBT-2 production soak with Home Assistant ZHA + OTBR achieved `99.89%–99.92%` Thread MAC ACK, `0` Spinel/RCP timeouts, `0` FCS errors, and `62 ms` post-restart Zigbee unicast; bench oscilloscope sign-off and optional non-EFR32 `RadioHal` ports (ESP32-H2 / nRF54L15) remain ahead.

## Cryptographic Side-Channel Note

`Aes128` in `ieee802154-core` defaults to RustCrypto's `#![no_std]` `aes::Aes128Enc`, pairs it with `subtle::ConstantTimeEq` for CCM\* authentication-tag verification, and scrubs key material with `zeroize`. Unsafe-code enforcement is scoped by crate and feature: `zigbee-host` and `zigbee-znp` use `#![forbid(unsafe_code)]`, `ieee802154-core` uses `#![cfg_attr(not(any(feature = "aes-hw-esp32s3", feature = "aes-hw-ffi")), forbid(unsafe_code))]`, `zigbee-ncp` uses `#![cfg_attr(not(feature = "ffi"), forbid(unsafe_code))]` / `deny(unsafe_code)`, and `multipan-rcp` / `esp32s3-bridge` use `#![deny(unsafe_op_in_unsafe_fn)]` alongside the C shims.

- **Shipped EFR32MG24 binary (`open_multipan_zbt2.gbl`):** Offloads AES-128-ECB block encryption to the EFR32MG24 hardware `RADIOAES` peripheral via `sli_aes_crypt_ecb_radio` (`efr32_cryptoacc_aes128_ecb_encrypt_blocks`) to meet the 192 µs Enh-Ack turnaround budget without software AES table lookups.
- **Shipped ESP32-S3 NCP binary (`zbt2_multipan_bridge_ncp.bin`):** Built with `aes-hw-esp32s3` enabled, offloading AES-128-CCM\* block operations to the ESP32-S3 hardware AES peripheral.
- **Generic software & host targets (`x86_64`, `AArch64`, Cortex-M33 without HW AES):** RustCrypto `aes` uses constant-time hardware AES-NI / ARMv8 Crypto extensions on supported hosts and its bitsliced constant-time fixslice implementation on software targets with no secret-dependent table lookups or branches.

## Local USB & Flashing Threat Model

- **Local USB host trust boundary:** The `150 -> 300 -> 1200` baud-knock sequence on `if00` intentionally allows an attached USB host to enter bridge command mode, the MG24 Gecko Bootloader (`bz`), or ESP32-S3 ROM Download Mode (`be`) for unbrickable software recovery. Local USB host access is therefore the trust boundary for bootloader entry and firmware updates.
- **Fail-closed firmware verification & upgrade interlocks:** Both the Web Flasher and `scripts/zbt2_flash.py` enforce fail-closed SHA-256 verification against release `SHA256SUMS.txt` before flashing, and apply upgrade safety interlocks that protect `0x9000` NVS during in-place upgrades while reserving `0x0` merged writes for explicit full-install or revert flows.

## Supported Versions

| Version / Branch | Security Support | Notes |
| :--- | :---: | :--- |
| `main` / `v1.0.x` | Supported | Active security fixes and firmware releases |
| `< 1.0.0` | Unsupported | Upgrade to the latest `v1.0.x` release |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Security Advisories**:
https://github.com/gregoreesmaa/open-multipan/security/advisories/new

Please include:
1. Affected crate(s), firmware image(s), and commit SHA or release tag.
2. Root cause and impact (e.g., nonce reuse, MIC forgery, anti-replay bypass, cross-IID leakage, key disclosure, or RF regulatory clamp bypass).
3. A minimal reproduction test case or frame vector if available.

### Coordinated Vulnerability Disclosure (90-Day CVD) & CVE Process

- **Acknowledgment:** We aim to acknowledge receipt of private reports within **72 hours** and provide an initial triage assessment within 7 days.
- **Disclosure Window:** We follow a **90-day Coordinated Vulnerability Disclosure (CVD)** timeline from the initial report date. If a fix is released earlier, we coordinate public disclosure with the reporter after users have a reasonable window to update.
- **CVE Assignment:** For confirmed vulnerabilities with security impact in released firmware or crates, we request a CVE identifier directly through GitHub Security Advisories (CNA) and credit the reporter (unless anonymity is requested).

### Good-Faith Security Research Safe Harbor

We welcome good-faith security research conducted on your own hardware and local test networks in accordance with this policy. If you discover and privately report a vulnerability in Open-MultiPAN in good faith without exploiting other users' devices, accessing third-party networks without authorization, or disclosing details before coordinated remediation, we will not initiate legal action against you for your research.

### Upstream PSIRT Routing

If a vulnerability resides in an upstream dependency or silicon vendor component rather than Open-MultiPAN's own code, please report it directly to the responsible PSIRT (and optionally notify us if an Open-MultiPAN mitigation or pin bump is needed):

- **Silicon Labs (EFR32MG24 silicon, RAIL, Simplicity SDK, Gecko Bootloader):** Silicon Labs PSIRT (<https://www.silabs.com/security>, `security@silabs.com`)
- **Espressif Systems (ESP32-S3 silicon, ROM bootloader, ESP-IDF, `esp_tinyusb`):** Espressif PSIRT (<https://www.espressif.com/en/support/security-advisories>, `security@espressif.com`)
- **OpenThread (`otbr-agent`, OpenThread Spinel host):** OpenThread GitHub Security Advisories (<https://github.com/openthread/openthread/security/advisories>)
- **Zigbee 3.0 Stack (`ieee802154-core`, `zigbee-host`, `zigbee-znp`, `zigbee-ncp`):** `gregoreesmaa/open-znp` GitHub Security Advisories (<https://github.com/gregoreesmaa/open-znp/security/advisories/new>)
