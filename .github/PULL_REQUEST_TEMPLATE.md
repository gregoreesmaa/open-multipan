## Summary

<!-- Briefly describe what this PR changes and why. -->

## Affected Crates

- [ ] `ieee802154-core` (`no_std`, zero alloc)
- [ ] `multipan-rcp` (`no_std`, zero alloc)
- [ ] `esp32s3-bridge` (`no_std`, zero alloc)
- [ ] `zigbee-host` (`std` / ESP-IDF)
- [ ] `zigbee-znp` (`no_std`)
- [ ] `zigbee-ncp` (`std` / ESP-IDF)
- [ ] `virtual-rf-sim` (`std`)
- [ ] Docs / CI / Tooling

## Verification Checklist

- [ ] Firmware crates (`ieee802154-core`, `multipan-rcp`, `esp32s3-bridge`) remain `#![no_std]` with zero heap allocation
- [ ] No unapproved external crate dependencies added (`esp32s3-bridge` remains zero-dep; only audited `#![no_std]` RustCrypto `aes`/`subtle`/`zeroize`)
- [ ] `cargo fmt --all -- --check` passes cleanly
- [ ] `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets -- -D warnings` passes cleanly
- [ ] `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` passes cleanly
- [ ] `RUSTFLAGS="-D warnings" cargo test --workspace` passes with 0 warnings
- [ ] `cargo run --release -p virtual-rf-sim -- --bench` passes without hot-path regression
