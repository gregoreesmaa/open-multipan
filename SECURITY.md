# Security Policy

## Scope

Open-MultiPAN implements security-critical IEEE 802.15.4, Thread, and Zigbee 3.0 cryptographic and framing primitives in pure `#![no_std]` Rust, including:

- **AES-128-CCM\*** authenticated encryption, MIC verification, and nonce construction (`ieee802154-core`)
- **Frame counter anti-replay protection** and per-neighbor/per-PAN key isolation (`ieee802154-core`, `zigbee-host`, `multipan-rcp`)
- **Zigbee 3.0 Trust Center key handling**, network key transport, and install-code / APS link key derivation (`zigbee-host`)
- **Multi-IID Spinel / HDLC-Lite framing** and PAN isolation across the ESP32-S3 dual-CDC bridge (`esp32s3-bridge`, `multipan-rcp`)

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Security Advisories**:
https://github.com/gregoreesmaa/open-multipan/security/advisories/new

Please include:
1. Affected crate(s) and commit SHA.
2. Root cause and impact (e.g., nonce reuse, MIC forgery, anti-replay bypass, cross-IID leakage, or key disclosure).
3. A minimal reproduction test case or frame vector if available.

We aim to acknowledge reports within 72 hours and coordinate a fix and disclosure timeline with the reporter.
