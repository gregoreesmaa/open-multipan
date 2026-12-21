# Contributing to Open-MultiPAN

Welcome, and thank you for helping improve Open-MultiPAN! Whether you are fixing a typo, reporting a bug, adding a test, or porting a new radio backend, we are glad you are here.

Because this stack runs directly on resource-constrained microcontrollers with tight radio timing, a few simple guardrails keep everything fast, deterministic, and safe. Please review the rules and checks below before opening a pull request.

---

## Core Engineering Rules

1. **Minimal, Audited `#![no_std]` Dependencies Only**: `esp32s3-bridge` is strictly zero-dependency pure Rust; across the rest of the workspace, only audited `#![no_std]` RustCrypto primitives (`aes`, `subtle`, `zeroize`) are permitted. Do not add other third-party crates to `Cargo.toml`.
2. **Strict `#![no_std]` & Zero Heap Allocation**: `esp32s3-bridge` and `multipan-rcp` (along with external `ieee802154-core` from `gregoreesmaa/zigbee-host`) must compile cleanly with `--no-default-features` and without `alloc`. Keep static SRAM footprints bounded and explicit.
3. **Zero Warnings**: Every crate and test target must build cleanly under `RUSTFLAGS="-D warnings"`.
4. **Minimal, Justified `unsafe`**: Prefer safe Rust. Any `unsafe` block must include a concise `// SAFETY:` comment proving soundness and upholding `Send`/`!Sync` and bounds invariants.
5. **Preserve Cryptographic & Timing Guarantees**: Do not introduce secret-dependent branches into AES-128/CCM* code, and never violate the `<192 us` IEEE 802.15.4 ACK turnaround budget (`MAX_ACK_GEN_BUDGET_US = 152`).

---

## Local Verification Checklist

The easiest way to run the local test suite is the unified runner:

```bash
# Fast local verification (default: formatting, clippy, no_std, unit tests, RF sim)
bash scripts/run_all_tests.sh

# Optional deeper tiers
bash scripts/run_all_tests.sh --firmware  # Also build real EFR32MG24 .gbl + ESP32-S3 .bin images
bash scripts/run_all_tests.sh --docker    # Also run the live Docker E2E suites
bash scripts/run_all_tests.sh --all       # Run all 5 tiers end-to-end
```

You can also run each CI gate directly with `cargo`:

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

On Windows PowerShell, set `$env:RUSTFLAGS = "-D warnings"` and `$env:RUSTDOCFLAGS = "-D warnings"` before running the `cargo` commands above.

### Benchmark Regression Discipline
If your change touches a hot path – `ieee802154-core` (AES-128-CCM*, frame parsing/building, CRC), `esp32s3-bridge` (HDLC-Lite, `SpscRing`, mux), `multipan-rcp` (`SourceMatchTable`, `BCMATCH` Enh-Ack path, `TxArbiter`), or `zigbee-host` (`StormShaper`, NWK crypto) – run `cargo run --release -p virtual-rf-sim -- --bench` before and after your change and include the delta in your PR description.

---

## Hardware-HAL Roadmap

`multipan-rcp` and `esp32s3-bridge` are deliberately decoupled from vendor SDKs through clean Rust traits (`RadioHal` in `crates/multipan-rcp/src/hal.rs` and byte/frame rings in `crates/esp32s3-bridge`). Contributions implementing hardware backends are especially welcome:

- **Silicon Labs EFR32MG24 *(implemented for ZBT-2)***: `RadioHal` implementation over RAIL / `efr32mg24` PAC with atomic hardware CCA+TX, internal CSMA/MAC retry, hardware AES-ECB, and `BCMATCH` ISR wiring (`on_header_prefix` -> `transmit_at(rx_end_us + 192)`).
- **Espressif ESP32-S3 *(implemented for ZBT-2)***: Splitting `DualCdcBridge` into separate USB-core and Radio-core halves over `SpscRing::split()`, wired to TinyUSB / `embassy-usb` dual CDC-ACM (`HostPort::Thread` / `HostPort::Zigbee`) with USB NAK backpressure and UART DMA.
- **Espressif ESP32-H2 *(future `RadioHal` target)***: RISC-V `RadioHal` backend using the ESP32-H2 IEEE 802.15.4 radio peripheral, atomic CCA+TX, and hardware auto-ACK/Enh-Ack hooks.
- **Nordic nRF54L15 / nRF52840 *(future `RadioHal` target)***: `RadioHal` backend using `RADIO` + `DPPI`/`TIMER` microsecond hardware timestamping, atomic CCA+TX, and `BCMATCH` event-to-task shortcuts.

---

## Upstream Etiquette

Open-MultiPAN works alongside upstream projects that have strict support boundaries and contribution policies. Please respect them:

- **`Nerivec/zigbee-on-host` (`zoh`):** Upstream's `AI_POLICY.md` requires **100% human-authored issues and pull requests** (no LLM-generated bug reports, comments, or patches). Never open `zigbee-on-host` issues directly from an Open-MultiPAN ZBT-2 setup unless you have isolated and reproduced the issue independently as a human contributor on a supported setup.
- **Nabu Casa (Home Assistant / Connect ZBT-2 / OTBR):** Open-MultiPAN is unofficial community firmware. **Do not open Nabu Casa support tickets, GitHub issues, or warranty requests while running Open-MultiPAN firmware.** Always flash official stock firmware back first (see [docs/REVERT_TO_STOCK.md](docs/REVERT_TO_STOCK.md)) and confirm whether the issue reproduces on stock firmware before contacting Nabu Casa.
- **Zigbee2MQTT:** File ZBT-2 MultiPAN bridge or RCP issues in **this repository** first using the ZBT-2 Bug Report template so we can triage whether the fault is in our firmware/Spinel layer before involving upstream maintainers.

---

## Clean-Room Policy

Open-MultiPAN is developed under a strict clean-room discipline. All protocol, cryptographic, scheduler, and bridge implementations must be authored solely from publicly available specifications (see [docs/SPEC_INDEX.md](docs/SPEC_INDEX.md)).

- **Do not** copy, adapt, translate, or submit code from proprietary vendor SDK internals (such as Silicon Labs Simplicity SDK / RAIL implementation files), decompiled firmware binaries, or NDA-restricted specifications.
- Hardware shims (such as `firmware/efr32mg24-rail-shim/`) may call only documented public vendor C APIs and must not vendor proprietary SDK source files into this repository.
- Any file derived from a permissively licensed upstream open-source project must retain upstream copyright notices, declare its exact SPDX license identifier, and document modifications per Apache-2.0 Section 4(b).

---

## Developer Certificate of Origin (DCO 1.1)

Every commit submitted in a pull request must include a `Signed-off-by` trailer certifying the [Developer Certificate of Origin (DCO) v1.1](https://developercertificate.org/):

```bash
git commit -s -m "your commit message"
```

This appends `Signed-off-by: Your Name <your.email@example.com>` and confirms you have the legal right to submit the contribution under this project's license. Pull requests missing DCO sign-off will fail the CI `dco` check.

---

## Licensing

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual-licensed under the MIT License (`LICENSE-MIT`) and the Apache License, Version 2.0 (`LICENSE-APACHE`), without any additional terms or conditions (except modifications to the two Apache-2.0-only derived files listed in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md), which remain under Apache-2.0).
