## Summary

<!-- Briefly describe what this PR changes and why. -->

## Affected Areas

Local 3-crate workspace (`open-multipan`) and tooling:

- [ ] `multipan-rcp` (`no_std`, zero alloc)
- [ ] `esp32s3-bridge` (`no_std`, zero alloc)
- [ ] `virtual-rf-sim` (`std`)
- [ ] Firmware (`firmware/efr32mg24-rail-shim`, `firmware/zbt2-stock-multipan`)
- [ ] Web Flasher (`web/`) / CLI (`scripts/zbt2_flash.py`)
- [ ] Docs / CI / Tooling

> **Note:** `ieee802154-core`, `zigbee-host`, `zigbee-znp`, and `zigbee-ncp` are external crates maintained in [`gregoreesmaa/zigbee-host`](https://github.com/gregoreesmaa/zigbee-host) and pinned via `Cargo.toml`. Open Zigbee stack / ZNP NCP PRs there first, then bump the pinned rev here.

## Verification Checklist

- [ ] Firmware crates (`multipan-rcp`, `esp32s3-bridge`) remain `#![no_std]` with zero heap allocation
- [ ] No unapproved external crate dependencies added (`esp32s3-bridge` remains zero-dep; only audited `#![no_std]` RustCrypto `aes`/`subtle`/`zeroize`)
- [ ] `cargo fmt --all -- --check` passes cleanly
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes cleanly
- [ ] `cargo doc --workspace --no-deps` passes cleanly
- [ ] `cargo test --workspace` passes with 0 warnings
- [ ] `cargo run --release -p virtual-rf-sim -- --bench` passes without hot-path regression
- [ ] If touching Web Flasher (`web/`) or CLI (`scripts/zbt2_flash.py`), verified flasher/CLI tests and SHA-256 / upgrade safety interlocks
