# Security Policy

## Scope

Open-MultiPAN is a clean-room `#![no_std]` Rust architecture and virtual-RF simulation prototype for IEEE 802.15.4, Thread, and Zigbee Multi-PAN. Security-relevant mechanisms **implemented today** include:

- **AES-128-CCM\*** authenticated encryption, constant-time MIC verification, and nonce construction validated against FIPS-197 and IEEE 802.15.4 Annex C test vectors (`ieee802154-core`)
- **Volatile key zeroization** on `Drop` and per-IID soft-reset (`ieee802154-core`, `multipan-rcp`, `zigbee-host`)
- **Per-sender monotonic anti-replay** rejecting stale frame counters and `u32::MAX` counter exhaustion (`ieee802154-core`, `zigbee-host`)
- **Non-volatile frame-counter persistence** hooks to prevent counter reuse across coordinator restarts (`zigbee-host`)
- **Cross-IID reset and state isolation** across the dual-CDC bridge and RCP (`esp32s3-bridge`, `multipan-rcp`)

> **Not yet implemented:** Full Zigbee 3.0 COTS commissioning — including Trust Center Link Key (TCLK) exchange, install-code / APS link key derivation, and router-mediated `Update-Device`/`Tunnel-Data` joining — is on the roadmap and not present in the current prototype.

## Cryptographic Side-Channel Note

`Aes128` in `ieee802154-core` uses branchless SWAR `MixColumns` paired with a 256-byte S-box lookup table (`SBOX[256]`).

- On **cacheless Cortex-M33 MCUs** (the primary embedded RCP target), this design has no secret-dependent branches and executes in constant time.
- On **cached desktop/server CPUs**, table lookups into a 256-byte S-box are **not** immune to cache-timing side-channel attacks.
- For production silicon deployments, bind the chip's dedicated **hardware AES-ECB peripheral** (e.g., EFR32 CRYPTOACC, nRF54 CRACEN, or ESP32-H2 AES accelerator) behind the cipher boundary rather than relying on software S-box lookups.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Security Advisories**:
https://github.com/gregoreesmaa/open-multipan/security/advisories/new

Please include:
1. Affected crate(s) and commit SHA.
2. Root cause and impact (e.g., nonce reuse, MIC forgery, anti-replay bypass, cross-IID leakage, or key disclosure).
3. A minimal reproduction test case or frame vector if available.

We aim to acknowledge reports within 72 hours and coordinate a fix and disclosure timeline with the reporter.
