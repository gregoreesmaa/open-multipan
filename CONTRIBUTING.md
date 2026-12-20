# Contributing to Open-MultiPAN

Thank you for your interest in contributing to Open-MultiPAN. This workspace is engineered as a lean, deterministic embedded systems stack; please follow the invariants and verification gates below before opening a pull request.

---

## Core Engineering Rules

1. **Minimal, Audited `#![no_std]` Dependencies Only**: `esp32s3-bridge` is strictly zero-dependency pure Rust; across the rest of the workspace, only audited `#![no_std]` RustCrypto primitives (`aes`, `subtle`, `zeroize`) are permitted. Do not add other third-party crates to `Cargo.toml`.
2. **Strict `#![no_std]` & Zero Heap Allocation**: `esp32s3-bridge` and `multipan-rcp` (along with external `ieee802154-core` from `gregoreesmaa/zigbee-host`) must compile cleanly with `--no-default-features` and without `alloc`. Keep static SRAM footprints bounded and explicit.
3. **Zero Warnings**: Every crate and test target must build cleanly under `RUSTFLAGS="-D warnings"`.
4. **Minimal, Justified `unsafe`**: Prefer safe Rust. Any `unsafe` block must include a concise `// SAFETY:` comment proving soundness and upholding `Send`/`!Sync` and bounds invariants.
5. **Preserve Cryptographic & Timing Guarantees**: Do not introduce secret-dependent branches into AES-128/CCM* code, and never violate the `<192 us` IEEE 802.15.4 ACK turnaround budget (`MAX_ACK_GEN_BUDGET_US = 152`).

---

## Local Verification Checklist

Run the full CI gate locally before submitting changes:

```bash
# 1. Format check
cargo fmt --all -- --check

# 2. Clippy lint check (all targets, warnings as errors)
RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings

# 3. Embedded no_std verification (with warnings as errors)
# Note: ieee802154-core, zigbee-host, and zigbee-ncp live in gregoreesmaa/zigbee-host.
RUSTFLAGS="-D warnings" cargo check \
  -p esp32s3-bridge \
  -p multipan-rcp \
  --no-default-features

# 4. Full workspace unit & integration tests
RUSTFLAGS="-D warnings" cargo test --workspace

# 5. Rustdoc check (warnings denied)
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

# 6. Deterministic 2.4 GHz RF simulation scenarios
RUSTFLAGS="-D warnings" cargo run --release -p virtual-rf-sim

# 7. Hot-path micro-benchmark regression check
RUSTFLAGS="-D warnings" cargo run --release -p virtual-rf-sim -- --bench
```

On Windows PowerShell, set `$env:RUSTFLAGS = "-D warnings"` and `$env:RUSTDOCFLAGS = "-D warnings"` prior to running the `cargo` commands.

### Benchmark Regression Discipline
Whenever modifying `ieee802154-core` (AES-128-CCM*, frame parsing/building, CRC), `esp32s3-bridge` (HDLC-Lite, `SpscRing`, mux), `multipan-rcp` (`SourceMatchTable`, `BCMATCH` Enh-Ack path, `TxArbiter`), or `zigbee-host` (`StormShaper`, NWK crypto), compare `cargo run --release -p virtual-rf-sim -- --bench` before and after your change and include the delta in your PR description.

---

## Hardware-HAL Roadmap

`multipan-rcp` and `esp32s3-bridge` are deliberately decoupled from vendor SDKs via clean Rust traits (`RadioHal` in `crates/multipan-rcp/src/hal.rs` and byte/frame rings in `crates/esp32s3-bridge`). Contributions implementing hardware backends are especially welcome:

- **Silicon Labs EFR32MG24 (ZBT-2 target)**: `RadioHal` implementation over RAIL / `efr32mg24` PAC with atomic hardware CCA+TX, internal CSMA/MAC retry, hardware AES-ECB, and `BCMATCH` ISR wiring (`on_header_prefix` -> `transmit_at(rx_end_us + 192)`).
- **Espressif ESP32-S3**: Splitting `DualCdcBridge` into separate USB-core and Radio-core halves over `SpscRing::split()`, wired to TinyUSB / `embassy-usb` dual CDC-ACM (`HostPort::Thread` / `HostPort::Zigbee`) with USB NAK backpressure and UART DMA.
- **Espressif ESP32-H2**: RISC-V `RadioHal` backend using the ESP32-H2 IEEE 802.15.4 radio peripheral, atomic CCA+TX, and hardware auto-ACK/Enh-Ack hooks.
- **Nordic nRF54L15 / nRF52840**: `RadioHal` backend using `RADIO` + `DPPI`/`TIMER` microsecond hardware timestamping, atomic CCA+TX, and `BCMATCH` event-to-task shortcuts.

---

## Upstream Etiquette

Open-MultiPAN integrates with upstream projects that have strict support boundaries and contribution policies. Please respect them:

- **`Nerivec/zigbee-on-host` (`zoh`):** Upstream's `AI_POLICY.md` requires **100% human-authored issues and pull requests** (no LLM-generated bug reports, comments, or patches). Never open `zigbee-on-host` issues directly from an Open-MultiPAN ZBT-2 setup unless you have isolated and reproduced the issue independently as a human contributor on a supported setup.
- **Nabu Casa (Home Assistant / Connect ZBT-2 / OTBR):** Open-MultiPAN is unofficial community firmware. **Do not open Nabu Casa support tickets, GitHub issues, or warranty requests while running Open-MultiPAN firmware.** Always flash official stock firmware back first (see [docs/REVERT_TO_STOCK.md](docs/REVERT_TO_STOCK.md)) and confirm whether the issue reproduces on stock firmware before contacting Nabu Casa.
- **Zigbee2MQTT:** File ZBT-2 MultiPAN bridge or RCP issues in **this repository** first using the ZBT-2 Runtime Bug template so we can triage whether the fault is in our firmware/Spinel layer before involving upstream maintainers.

---

## Licensing

By contributing to Open-MultiPAN, you agree that your contributions will be dual-licensed under the MIT License (`LICENSE-MIT`) and the Apache License, Version 2.0 (`LICENSE-APACHE`), at the user's option.
