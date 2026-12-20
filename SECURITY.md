# Security Policy

## Scope

Open-MultiPAN is a clean-room `#![no_std]` Rust architecture and virtual-RF simulation prototype for IEEE 802.15.4, Thread, and Zigbee Multi-PAN. Security-relevant mechanisms **implemented today** include:

- **AES-128-CCM\*** authenticated encryption, constant-time MIC verification, and nonce construction validated against FIPS-197 and IEEE 802.15.4 Annex C test vectors (`ieee802154-core`)
- **Audited `#![no_std]` cryptographic primitives & key zeroization**: `Aes128` wraps RustCrypto's `aes::Aes128Enc`, CCM\* tag verification uses `subtle::ConstantTimeEq`, and key material is scrubbed via `zeroize` on `Drop` and per-IID soft-reset (`ieee802154-core` and `zigbee-host` enforce `#![forbid(unsafe_code)]`; `multipan-rcp` scrubs per-IID keys on soft-reset)
- **Zigbee 3.0 commissioning security** — Permit-Join timer enforcement, official BDB §10.1 Install-Code CRC-16 + AES-MMO-128 link-key derivation, full Trust Center Link Key (TCLK) exchange (`Request-Key`/`Transport-Key`/`Verify-Key`/`Confirm-Key`) with constant-time hash verification, and router-mediated `Update-Device` joining (`zigbee-host`)
- **Per-sender monotonic anti-replay & NV persistence** rejecting stale frame counters and `u32::MAX` counter exhaustion, with non-volatile `incoming_frame_counters` export/restore across coordinator restarts (`ieee802154-core`, `zigbee-host`)
- **Cross-IID reset and state isolation** across the split dual-core CDC bridge (`UsbCoreHalf`/`RadioCoreHalf`) and RCP (`esp32s3-bridge`, `multipan-rcp`)

> **Hardware & integration status (`v0.1.0` / `5a1bfd1`):** EFR32MG24 silicon (`open_multipan_zbt2.gbl`, `170,568 B`, direct-MMIO `RADIOAES` via `sli_aes_crypt_ecb_radio`) and ESP32-S3 (`zbt2_multipan_bridge_ncp.bin`, `766,512 B` with 8 MB dual-OTA + automatic rollback, `zigbee-host v0.2.4` / `84e9ec4`, onboard `zigbee-ncp` for Home Assistant ZHA `radio_type: znp` and Zigbee2MQTT `adapter: zstack`, plus Spinel `adapter: zoh` mode) are live-verified on Connect ZBT-2 hardware alongside stock HA OTBR `3.5.0`, Home Assistant ZHA, and Zigbee2MQTT `2.14.4`. Live multi-day ZBT-2 production soak with Home Assistant ZHA + OTBR achieved `99.89%–99.92%` Thread MAC ACK, `0` Spinel/RCP timeouts, `0` FCS errors, and `62 ms` post-restart Zigbee unicast; bench oscilloscope sign-off and optional non-EFR32 `RadioHal` ports (ESP32-H2 / nRF54L15) remain ahead.

## Cryptographic Side-Channel Note

`Aes128` in `ieee802154-core` delegates block encryption to RustCrypto's `#![no_std]` `aes::Aes128Enc`, pairs it with `subtle::ConstantTimeEq` for CCM\* authentication-tag verification, and scrubs key material with `zeroize` (`ieee802154-core` and `zigbee-host` both enforce `#![forbid(unsafe_code)]`).

- On **Cortex-M33 and generic software targets**, RustCrypto `aes` executes its bitsliced constant-time fixslice implementation with no secret-dependent table lookups or branches.
- On **x86_64 / AArch64 hosts**, RustCrypto `aes` automatically uses constant-time hardware AES-NI / ARMv8 Crypto extensions where available.
- For production radio MCUs, you may additionally bind the chip's dedicated **hardware AES-ECB peripheral** (e.g., EFR32 CRYPTOACC, nRF54 CRACEN, or ESP32-H2 AES accelerator) behind the cipher boundary to offload CPU cycles during the 192 µs Enh-Ack window.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Security Advisories**:
https://github.com/gregoreesmaa/open-multipan/security/advisories/new

Please include:
1. Affected crate(s) and commit SHA.
2. Root cause and impact (e.g., nonce reuse, MIC forgery, anti-replay bypass, cross-IID leakage, or key disclosure).
3. A minimal reproduction test case or frame vector if available.

We aim to acknowledge reports within 72 hours and coordinate a fix and disclosure timeline with the reporter.
