# Security Policy

## Scope

Open-MultiPAN is a clean-room `#![no_std]` Rust firmware and protocol stack for simultaneous IEEE 802.15.4 Thread and Zigbee Multi-PAN on Connect ZBT-2 hardware (backed by a deterministic virtual-RF verification harness). Security-relevant mechanisms **implemented today** include:

- **AES-128-CCM\*** authenticated encryption, constant-time MIC verification, and nonce construction validated against FIPS-197 and IEEE 802.15.4 Annex C test vectors (`ieee802154-core`)
- **Well-vetted `#![no_std]` cryptographic primitives, unsafe-code boundaries & key zeroization**: `Aes128` wraps RustCrypto's `aes::Aes128Enc` (with hardware AES acceleration on shipped EFR32MG24 and ESP32-S3 targets), CCM\* tag verification uses `subtle::ConstantTimeEq`, and key material is scrubbed via `zeroize` on `Drop` and per-IID soft-reset (`multipan-rcp` scrubs per-IID keys on soft-reset). Unsafe-code policies per crate: `zigbee-host` and `zigbee-znp` enforce `#![forbid(unsafe_code)]`; `ieee802154-core` enforces `#![cfg_attr(not(feature = "esp32s3-hw-aes"), forbid(unsafe_code))]` (with `esp32s3-hw-aes` enabled in the shipped ESP32-S3 NCP binary); `zigbee-ncp` uses `#![cfg_attr(not(feature = "ffi"), forbid(unsafe_code))]` / `deny(unsafe_code)`; and `open-multipan`'s `multipan-rcp` and `esp32s3-bridge` enforce `#![deny(unsafe_op_in_unsafe_fn)]` alongside the C shims.
- **Zigbee 3.0 commissioning security** — Permit-Join timer enforcement, official BDB §10.1 Install-Code CRC-16 + AES-MMO-128 link-key derivation, full Trust Center Link Key (TCLK) exchange (`Request-Key`/`Transport-Key`/`Verify-Key`/`Confirm-Key`) with constant-time hash verification, and router-mediated `Update-Device` joining (`zigbee-host`)
- **Per-sender monotonic anti-replay & NV persistence** rejecting stale frame counters and `u32::MAX` counter exhaustion, with non-volatile `incoming_frame_counters` export/restore across coordinator restarts (`ieee802154-core`, `zigbee-host`)
- **Cross-IID reset and state isolation** across the split dual-core CDC bridge (`UsbCoreHalf`/`RadioCoreHalf`) and RCP (`esp32s3-bridge`, `multipan-rcp`)

> **Hardware & integration status (`v0.1.0` / `5a1bfd1`):** EFR32MG24 silicon (`open_multipan_zbt2.gbl`, `170,568 B`, direct-MMIO `RADIOAES` via `sli_aes_crypt_ecb_radio`) and ESP32-S3 (`zbt2_multipan_bridge_ncp.bin`, `766,512 B` on a dual-OTA-ready 8 MB partition layout, `zigbee-host v0.2.4` / `84e9ec4`, onboard `zigbee-ncp` for Home Assistant ZHA `radio_type: znp` and Zigbee2MQTT `adapter: zstack`, plus Spinel `adapter: zoh` mode) are live-verified on Connect ZBT-2 hardware alongside stock HA OTBR `3.5.0`, Home Assistant ZHA, and Zigbee2MQTT `2.14.4`. Live multi-day ZBT-2 production soak with Home Assistant ZHA + OTBR achieved `99.89%–99.92%` Thread MAC ACK, `0` Spinel/RCP timeouts, `0` FCS errors, and `62 ms` post-restart Zigbee unicast; bench oscilloscope sign-off and optional non-EFR32 `RadioHal` ports (ESP32-H2 / nRF54L15) remain ahead.

## Cryptographic Side-Channel Note

`Aes128` in `ieee802154-core` defaults to RustCrypto's `#![no_std]` `aes::Aes128Enc`, pairs it with `subtle::ConstantTimeEq` for CCM\* authentication-tag verification, and scrubs key material with `zeroize`. Unsafe-code enforcement is scoped by crate and feature: `zigbee-host` and `zigbee-znp` use `#![forbid(unsafe_code)]`, `ieee802154-core` uses `#![cfg_attr(not(feature = "esp32s3-hw-aes"), forbid(unsafe_code))]`, `zigbee-ncp` uses `#![cfg_attr(not(feature = "ffi"), forbid(unsafe_code))]` / `deny(unsafe_code)`, and `multipan-rcp` / `esp32s3-bridge` use `#![deny(unsafe_op_in_unsafe_fn)]` alongside the C shims.

- **Shipped EFR32MG24 binary (`open_multipan_zbt2.gbl`):** Offloads AES-128-ECB block encryption to the EFR32MG24 hardware `RADIOAES` peripheral via `sli_aes_crypt_ecb_radio` (`efr32_cryptoacc_aes128_ecb_encrypt_blocks`) to meet the 192 µs Enh-Ack turnaround budget without software AES table lookups.
- **Shipped ESP32-S3 NCP binary (`zbt2_multipan_bridge_ncp.bin`):** Built with `esp32s3-hw-aes` enabled, offloading AES-128-CCM\* block operations to the ESP32-S3 hardware AES peripheral.
- **Generic software & host targets (`x86_64`, `AArch64`, Cortex-M33 without HW AES):** RustCrypto `aes` uses constant-time hardware AES-NI / ARMv8 Crypto extensions on supported hosts and its bitsliced constant-time fixslice implementation on software targets with no secret-dependent table lookups or branches.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Security Advisories**:
https://github.com/gregoreesmaa/open-multipan/security/advisories/new

Please include:
1. Affected crate(s) and commit SHA.
2. Root cause and impact (e.g., nonce reuse, MIC forgery, anti-replay bypass, cross-IID leakage, or key disclosure).
3. A minimal reproduction test case or frame vector if available.

We aim to acknowledge reports within 72 hours and coordinate a fix and disclosure timeline with the reporter.
