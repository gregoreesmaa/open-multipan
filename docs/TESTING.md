# Open-MultiPAN Test Architecture

Every verification gate in `open-multipan` is organized into **5 clean, non-overlapping tiers** codified in GitHub Actions (`.github/workflows/ci.yml`, `.github/workflows/firmware-build.yml`, `.github/workflows/docker-e2e.yml`) and runnable locally via [`scripts/run_all_tests.sh`](../scripts/run_all_tests.sh).

## Quick Commands

```bash
# Fast local verification (Tiers 1–3: Rust, C99 harnesses, JS/Python/Bash tooling)
bash scripts/run_all_tests.sh --fast

# Include real ZBT-2 hardware firmware builds & ELF symbol gates (Tier 4)
bash scripts/run_all_tests.sh --firmware

# Include 9-suite live Docker E2E with stock otbr-agent, zigbee-herdsman & Wireshark (Tier 5)
bash scripts/run_all_tests.sh --docker

# Full 5-tier verification (all gates)
bash scripts/run_all_tests.sh --all
```

## The 5-Tier Test Pyramid

| Tier | Scope | Suites & Key Invariants | CI Workflow |
|---|---|---|---|
| **Tier 1** | **Rust `#![no_std]` & Host Crates** | `cargo fmt --check`, `clippy -- -D warnings` (`0` warnings), `--no-default-features` (`no_std` + `thumbv8m.main-none-eabihf`), `small-crc`, **`815/815`** Rust workspace unit/property/clean-room/dual-core/micro-hop/ZNP/NCP tests (`cargo test --workspace`), **`10/10`** RAIL shim Rust tests, deterministic virtual RF scenarios (1–12), micro-benchmarks, rustdoc | `ci.yml` |
| **Tier 2** | **C99 Firmware Harnesses & ABI** | EFR32MG24 RAIL shim strict C99 stub compile + 18-symbol ABI gate + **`35/35`** mock-RAIL regression tests (`firmware/efr32mg24-rail-shim/tests/test_rail_hal_shim.c`, covering atomic channel/TX-power sync, Ch 26 `0 dBm` clamp & restore, deferred RX FIFO overflow reset, preempted calibration RX recovery, stuck ACK/host TX watchdogs); ESP32-S3 Spinel mux + command-mode parser + USB/flasher control-plane FSM 22 C99 tests (`test_spinel_iid_mux.c`) + 4 microsecond-accurate `460800` bps 2-wire UART saturation tests (`test_uart_460800_saturation.c`) | `ci.yml` & `firmware-build.yml` |
| **Tier 3** | **Host Tooling & Hygiene** | Z2M `StormShaper` Node suite (`30/30`), `zbt2_canary_check.py --self-test` (`29/29`, incl. optional HW telemetry gates), `analyze_mg24_elf.py --self-test` (`7/7`), `verify_backups.sh --self-test` (`11/11`), OSS & ZBT-2 hardware regression gate (`.slcp` incl. `SL_STACK_SIZE=8192`, `sl_iostream_eusart_vcom_config.h`, `udev/70-open-multipan-zbt2.rules`), `bash -n` on all scripts, strict LF (`0` CR bytes) | `ci.yml` |
| **Tier 4** | **Real Hardware Firmware & ELF Gates** | Cortex-M33 `libefr32mg24_rail_shim.a` + Simplicity SDK `open_multipan_zbt2.gbl` (`170,568 B`, `GBL3Image` CRC32 at `0x08006000`), ELF symbol gates (`0` `__rust_alloc`, `0` `nvm3_`, `0` software AES `fixslice`, `0` `sl_se_aes_crypt_ecb`; required `RAIL_ConfigTxPower`, `RAIL_ConfigCal`, `RAIL_Calibrate`, `RAIL_GetRxTimeFrameEndAlt`, `sl_device_init_emu`, `efr32_cryptoacc_aes128_ecb_encrypt_blocks`, `sli_aes_crypt_ecb_radio`) + `analyze_mg24_elf.py` ISR stack/RAM/Flash budget proof; ESP-IDF v5.4.1 `zbt2_multipan_bridge_ncp.bin` (`766,512 B` with `-DZBT2_ZIGBEE_NCP=1`, 8 MB dual-OTA + automatic rollback, `zigbee-host v0.2.4` / `84e9ec4`) | `firmware-build.yml` |
| **Tier 5** | **Live Multi-Container Docker E2E & ZBT-2 Silicon** | 9 suites via `docker/run_all_e2e.sh`: parallel image build, fail-loud Wireshark `tshark` oracle (Thread 2015 decrypted + Zigbee), Dual-Host Torture (OTBR + ZoH), 4-Container Mesh + SED + PCAP, Thread Leader Failover + SED, 5-Container Real-World Chaos (RW-07/18/20/36/50), PHY-Faulted ±40ppm Drift + 15% ACK Drop + `u32` Wraparound, Real upstream `universal-silabs-flasher` (`Zbt2Flasher`) bootloader/rollback E2E, and Join-Existing-BR (HomePod-Mini-like) E2E. Live ZBT-2 (`v0.1.0` / `5a1bfd1`, `2026-12-07-microhop`) verified: multi-day production soak with Home Assistant ZHA + OTBR (`99.89%–99.92%` Thread MAC ACK, `0` Spinel/RCP timeouts, `0` FCS errors, `62 ms` post-restart Zigbee unicast), `ot-ctl scan` (Ch 11–26) in `4.92 s` discovering Ch 25 Apple Thread mesh (`0` crashes), `touchlink/scan` (16 ch) in `11.1 s` (`0` OTBR crashes, `160 ms` Ch 15 recovery), and `Living room` Group 4 rapid slider in `696 ms`. | `docker-e2e.yml` |
