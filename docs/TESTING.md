# Open-MultiPAN Test Architecture

Every verification gate in `open-multipan` is organized into **5 clean, non-overlapping tiers** codified in GitHub Actions (`.github/workflows/ci.yml`, `.github/workflows/firmware-build.yml`, `.github/workflows/docker-e2e.yml`) and runnable locally via [`scripts/run_all_tests.sh`](../scripts/run_all_tests.sh).

## Quick Commands

```bash
# Fast local verification (Tiers 1–3: Rust, C99 harnesses, Python/Bash tooling)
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
| **Tier 1** | **Rust `#![no_std]` & Host Crates** | `cargo fmt --check`, `clippy -- -D warnings` (`0` warnings), `--no-default-features` (`no_std` + `thumbv8m.main-none-eabihf`), Rust workspace unit/property/clean-room/dual-core/micro-hop/fuzz-regression tests (`cargo test --workspace`), RAIL shim Rust unit/integration tests, deterministic virtual RF scenarios (1–12), micro-benchmarks, rustdoc | `ci.yml` |
| **Tier 2** | **C99 Firmware Harnesses & ABI** | EFR32MG24 RAIL shim strict C99 stub compile + 27-symbol ABI gate + mock-RAIL regression suite (`firmware/efr32mg24-rail-shim/tests/test_rail_hal_shim.c`, covering atomic channel/TX-power sync, Ch 26 `0 dBm` clamp & restore, deferred RX FIFO overflow reset, preempted calibration RX recovery, stuck ACK/host TX watchdogs); ESP32-S3 Spinel mux + command-mode parser + USB/flasher control-plane FSM suite (`test_spinel_iid_mux.c`), microsecond-accurate `460800` bps 2-wire UART saturation suite (`test_uart_460800_saturation.c`), and ESP32-S3 host regression suite (`test_esp32s3_regressions.c`) | `ci.yml` |
| **Tier 3** | **Host Tooling & Hygiene** | Python CLI self-tests (`zbt2_canary_check.py`, `zbt2_enter_bootloader.py`, `zbt2_flash.py`, `analyze_mg24_elf.py`), Web Flasher unit/protocol tests (`node --test web/tests/*.test.mjs`), `verify_backups.sh --self-test`, license audit (`check_licenses.py`), OSS & ZBT-2 hardware regression gate (`check_hw_invariants.py`: `.slcp` incl. `SL_STACK_SIZE=8192`, `sl_iostream_eusart_vcom_config.h`, `udev/70-open-multipan-zbt2.rules`), `bash -n` on all scripts, strict LF (`0` CR bytes) | `ci.yml` |
| **Tier 4** | **Real Hardware Firmware & ELF Gates** | Cortex-M33 `libefr32mg24_rail_shim.a` + Simplicity SDK `open_multipan_zbt2.gbl` (`GBL3Image` CRC32 at `0x08006000`), ELF symbol gates (`0` `__rust_alloc`, `0` `nvm3_`, `0` `sl_se_aes_crypt_ecb`; `SW_AES_CACHE` cached fixslice AES-128 in thread mode for zero-ISR-blackout host TX; required `RAIL_ConfigTxPower`, `RAIL_ConfigCal`, `RAIL_Calibrate`, `RAIL_GetRxTimeFrameEndAlt`, `sl_device_init_emu`, `efr32_cryptoacc_aes128_ecb_encrypt_blocks`, `sli_aes_crypt_ecb_radio`) + `analyze_mg24_elf.py` ISR stack/RAM/Flash budget proof; ESP-IDF v5.4.1 `zbt2_multipan_bridge_ncp.bin` (built with `-DZBT2_ZIGBEE_NCP=1`, dual-OTA-ready 8 MB partition layout, `open-znp v1.0.0` with `profile-zbt2-esp32s3`, `aes-hw-esp32s3`, and `crc-small-table`) | `firmware-build.yml` |
| **Tier 5** | **Live Multi-Container Docker E2E & ZBT-2 Silicon** | 9 suites via `docker/run_all_e2e.sh`: parallel image build, fail-loud Wireshark `tshark` oracle (Thread 2015 decrypted + Zigbee), Dual-Host Torture (OTBR + ZoH), 4-Container Mesh + SED + PCAP, Thread Leader Failover + SED, 5-Container Real-World Chaos (RW-07/18/20/36/50), PHY-Faulted ±40ppm Drift + 15% ACK Drop + `u32` Wraparound, Real upstream `universal-silabs-flasher` (`Zbt2Flasher`) bootloader/rollback E2E, and Join-Existing-BR (HomePod-Mini-like) E2E. Live ZBT-2 (`v0.1.0` / `5a1bfd1`, `2026-12-07-microhop`) verified: multi-day production soak with Home Assistant ZHA + OTBR (`99.89%–99.92%` Thread MAC ACK, `0` Spinel/RCP timeouts, `0` FCS errors, `62 ms` post-restart Zigbee unicast), `ot-ctl scan` (Ch 11–26) in `4.92 s` discovering Ch 25 Apple Thread mesh (`0` crashes), `touchlink/scan` (16 ch) in `11.1 s` (`0` OTBR crashes, `160 ms` Ch 15 recovery), and multi-bulb Group 4 rapid slider in `696 ms`. | `docker-e2e.yml` |

---

## Live Connect ZBT-2 Silicon Proof

### v1.0.0 5-Stack Benchmark (Channel 15, 3 Rounds)

Measured on a **Home Assistant Connect ZBT-2** (`EFR32MG24` + `ESP32-S3`) on Raspberry Pi 5 over **3 rounds (108 Zigbee transactions per stack on Channel 15)**: 36x `Router A` 1-hop unicast On/Off + readback, 36x `Router B` 1-hop unicast On/Off + readback, 24x `Dimmer burst` 8-step `MoveToLevel` @ 120 ms spacing, and 12x `Groupcast` 2-member group On/Off + readback. For the head-to-head summary, see [README.md – Real-World Performance Benchmark](../README.md#real-world-performance-benchmark-v100).

| Stack / Mode | Startup | Reliability | Router A (W1)<br>mean (`p50` / `p95`) | Router B (W2)<br>mean (`p50` / `p95`) | Dimmer burst (W3)<br>mean (`p50` / `p95`) | Groupcast (W4)<br>mean (`p50` / `p95`) |
| :--- | ---: | :---: | ---: | ---: | ---: | ---: |
| **Baseline: Stock EmberZNet 7.5.1.0** *(Zigbee-only)* | 9,521 ms | **108/108 (100.0%)** | 53.0 ms (`51.0` / `62.7`) | 52.7 ms (`51.4` / `60.5`) | 51.2 ms (`49.0` / `63.1`) | 60.7 ms (`57.8` / `74.9`) |
| **Open-MultiPAN `v1.0.0` (Mode 4)** *(ESP32-S3 + live Thread router, 17 neighbors)* | **610 ms\*** | **108/108 (100.0%)** | 77.1 ms (`60.1` / `149.0`) | **46.0 ms** (`34.5` / `109.2`) | 78.3 ms (`56.8` / `151.1`) | 92.3 ms (`83.2` / `138.9`) |
| `open-znp` Mode 1 *(MG24 direct RAIL, Zigbee-only)* | 3,586 ms | 108/108 (100.0%) | 38.1 ms (`37.0` / `44.9`) | 36.8 ms (`36.0` / `43.6`) | 35.4 ms (`32.5` / `52.1`) | 48.9 ms (`38.2` / `89.6`) |
| `open-znp` Mode 2 *(ESP32-S3, Zigbee-only)* | 4,303 ms | 108/108 (100.0%) | 75.1 ms (`58.6` / `150.0`) | 130.3 ms (`49.9` / `87.8`) | 63.7 ms (`44.7` / `121.0`) | 76.9 ms (`68.4` / `121.8`) |
| `open-znp` Mode 3 *(Host Pi 5 over stock OT RCP 2.7.2.0, Zigbee-only)* | 844 ms | 108/108 (100.0%) | 88.8 ms (`69.7` / `158.7`) | 48.2 ms (`47.5` / `56.9`) | 73.9 ms (`58.9` / `145.5`) | 87.3 ms (`61.2` / `159.9`) |

> \* **Mode 4 methodology note:** Mode 4 waited **20 s after OTBR promoted to `router`** (so initial Thread MLE and Matter IPv6 sync settled) and ran with `--no-restore` using warm NVS/routes directly after Mode 2.

### v1.0.0 Thread / Matter Mesh Benchmark (Channel 15, 3 Rounds)

Measured on the same **Home Assistant Connect ZBT-2** + Raspberry Pi 5 over **3 rounds x 80 ICMPv6 `ot-ctl ping` packets (32 B payload)** across **3 always-on Thread FTD routers** on Channel 15 (16 neighbors, **20 s post-`router` settle window**): 180 standard pings (@ 0.2 s) + 60 rapid burst pings (@ 0.05 s) = **240 pings per stack**. This measures Thread mesh ICMPv6 round-trip latency (`ot-ctl ping`), not full Matter app-layer command latency. For the compact summary, see [README.md - Real-World Performance Benchmark](../README.md#real-world-performance-benchmark-v100).

| Firmware | Delivery | Standard (180 @ 0.2 s)<br>mean (`p50` / `p95` / max) | Rapid Burst (60 @ 0.05 s)<br>mean (`p50` / `p95` / max) | Router A<br>mean (`p50` / `p95`) | Router B<br>mean (`p50` / `p95`) | Router C<br>mean (`p50` / `p95`) |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: |
| **Official Stock OpenThread RCP `2.7.2.0`** *(Thread/Matter-only baseline)* | **240/240 (100.0%)** | 27.7 ms (`22.0` / `60.0` / `150.0`) | 31.2 ms (`23.5` / `58.4` / `103.0`) | 25.8 ms (`21.0` / `47.0`) | 25.8 ms (`20.0` / `54.3`) | 31.7 ms (`23.0` / `82.3`) |
| **Open-MultiPAN `v1.0.0`** *(Thread + live 35-device Zigbee on 1 antenna)* | **240/240 (100.0%)** | **24.0 ms** (`21.0` / `41.0` / `87.0`) | **23.3 ms** (`21.0` / `35.3` / `64.0`) | **23.3 ms** (`22.0` / `35.1`) | **21.1 ms** (`18.5` / `30.1`) | **27.8 ms** (`21.0` / `51.4`) |

### Historical Multi-Day Silicon Soak (`v0.1.0` / `5a1bfd1`)

Measured on real Connect ZBT-2 silicon (`open_multipan_zbt2.gbl` `170,568 B` + ESP32-S3 `zbt2_multipan_bridge_ncp.bin` `766,512 B` on a dual-OTA-ready 8 MB partition layout, `zigbee-host v0.2.4` / `84e9ec4`, **`460,800 bps` `FLOW_CTRL_NONE`**) running stock HA **OTBR 3.5.0** (`if00`) + **Matter Server 9.3.0** + **Home Assistant ZHA (`radio_type: znp`)** and **Zigbee2MQTT 2.14.4** (`if02`, onboard `zigbee-ncp` `adapter: zstack` and `adapter: zoh` verified) concurrently on dynamic home Channel 15:

| Metric | Live Measured Result |
| :--- | :--- |
| **Firmware Identity (`NCP_VERSION`)** | `OPENTHREAD/0.1.0-open-multipan; EFR32MG24; 2026-12-07-microhop` (`v0.1.0` / `5a1bfd1`) |
| **Live Multi-Day Production Soak (HA ZHA + OTBR)** | **`99.89%–99.92%` Thread MAC ACK**, **`0` Spinel/RCP timeouts**, **`0` FCS errors**, **`62 ms`** post-restart Zigbee unicast |
| **Live Production Scale (`2026-12-13`, OTBR + Z2M/ZHA)** | **76 aggregate devices** (42 Thread + 34 Zigbee) on shared Ch 15 @ 6 dBm: **`0.16%` CCA fail**, **`99.92%` Thread unicast MAC ACK**, **`0` Zigbee `APS_NO_ACK` (`0xB7`)**, **`0` RCP resets** – even with `~15 MAC pkt/s` Thread load (~75% broadcast from offline-node retries + 2 chatty power plugs) |
| **Thread Mesh Health** | **16/16 peer routers** (`LQ In = 3`), **130+ Matter-over-Thread entities** live |
| **Steady-State Unicast ACK & RF Integrity** | **100%** (8/8 Matter `ping_node`, 6/6 over-the-air `read_attribute` incl. SED, Aqara W500 write+readback), **0 `RxErrFcs`** / **0 `RxErrSec`** |
| **Live Off-Channel `ot-ctl scan` (Ch 11–26)** | **`4.92 s`** full 16-channel sweep discovering Ch 25 Apple Thread mesh with **`0` crashes** via bounded micro-hopping |
| **Live Off-Channel Zigbee `touchlink/scan` (16 ch)** | **`11.1 s`** full 16-channel Touchlink sweep with **`0` OTBR crashes** and instant Ch 15 home recovery (**`160 ms`**) |
| **Live Multi-Bulb Group Actuation** | `Living room` Group 4 rapid slider completed in **`696 ms`** (Two-Gear 9 s BTT `StormShaper`) |
| **MG24 Crash → Dual-IID Recovery** | **`< 50 ms`** proactive dual-IID `LAST_STATUS(RESET_*)` (vs. `10–30 s` host timeout) |
| **Verified Test Suite (`v0.1.0`)** | **`815/815`** Rust workspace tests (pre-split monorepo count before `zigbee-host` extraction) + **`10/10`** RAIL Rust tests + **`35/35`** C99 RAIL tests, **`0` clippy warnings** |
| **Revert to Official Stock Firmware** | **`< 60 s`** via intact Gecko Bootloader + `150 → 300 → 1200` escape hatch (no soldering or case opening) |

---

## 12 End-to-End Virtual-RF Stress Scenarios (Channel 15)

`virtual-rf-sim` wires `ZigbeeHost (IID 1)` + `SimThreadHost (IID 0)` → `DualCdcBridge` → `MultipanRcp<SimRadioHal>` → `VirtualRfMedium` across **12 deterministic scenarios** (`cargo run --release -p virtual-rf-sim`, from 35-device apartment topologies up to 400-node scale):

1. **Siri 20-Bulb + 10-Thread Burst:** Fires 20 Zigbee `Off` commands and 10 encrypted Thread `Off` commands simultaneously. All **20/20 Zigbee bulbs** collapse into **1 APS Groupcast**; **10/10 Thread nodes** turn off with **10/10 Enh-Acks** and **0 RF collisions**.
2. **Zigbee Crash & Hot-Restart:** Drops Zigbee USB CDC DTR/RTS mid-Thread traffic. `DualCdcBridge` injects `SoftResetIid`, wiping only Zigbee queues and source-match entries; **Thread loses 0/8 frames** and Zigbee hot-restarts cleanly with monotonic frame counters.
3. **SED Poll Storm & 192 µs Enh-Ack:** Runs 2006 Imm-Ack and 2015 Enh-Ack sleepy polls plus Thread uplinks. Every ACK lands strictly at `rx_end_us + 192 µs` with **0 FPB mismatches**, **0 CCM\* errors**, and exact IEEE 802.15.4-2015 §7.4.2.3 CSL Phase calculation.
4. **CSL Window Protection & PCAP Export:** Reserves a Thread CSL window while Zigbee bulk traffic is queued. Zigbee defers locally (`DeferredLocal`) with **0 CSMA retries burned**, Thread transmits cleanly inside the window, and the full on-air trace exports to `target/sim_capture.pcap` (`LINKTYPE_IEEE802_15_4_WITHFCS = 195`) – open it directly in Wireshark.
5. **Multi-Hop Relay & Hidden-Node:** Blocks direct RF between the RCP (`MAX_END_DEVICE_CHILDREN = 0`) and a distant sleepy sensor so a mains-powered Zigbee router relays the encrypted `ReportAttributes` hop-by-hop with 192 µs MAC Imm-Ack and hop-accurate `short_to_ieee` tracking, then blocks RF between two Thread nodes to reproduce a real hidden-node collision at the RCP.
6. **Apartment-Door 26-Bulb / 280 ms Apple Home Burst + Verification Sweep:** Replays the 26-command Apple Home burst with a stubborn bulb dropping the unacknowledged Groupcast and verifies staggered post-burst healing converges 100% of bulbs.
7. **Coordinator Reboot & NV Frame-Counter Persistence:** Persists and restores NWK/APS outgoing and `incoming_frame_counters` across a coordinator reboot with zero anti-replay lockouts.
8. **Asymmetric RF Matrix & Cross-Protocol Hidden-Node Collisions:** Validates directional RF asymmetry and cross-protocol (Thread ↔ Zigbee) hidden-node collisions at the shared RCP.
9. **Closed-Apartment-Door DIRIGERA Regression ("Stubborn Desk Lamp"):** End-to-end regression of the original apartment-door desk lamp bug confirming bounded corrective unicasts prevent optimistic-ACK state drift.
10. **MegaScale-400 (200 Zigbee Bulbs + 200 Encrypted Thread Nodes):** Stress-tests 10 Zigbee room groups (200 bulbs) concurrently with 200 encrypted Thread nodes under 192 µs Enh-Ack and CSL scheduling.
11. **Adversarial Kitchen-Sink Coexistence:** Combines a concurrent 10-fragment 1280 B Matter 6LoWPAN uplink burst, a 20-bulb Zigbee scene (with 2 wall-switch-offline bulbs + verification sweep), 5 Thread SED polls, and a protected Thread CSL window on shared Channel 15 – asserting **0 missed Enh-Acks**, **0 CSL violations**, **0 RF collisions**, and **100% online bulb delivery** (18/18 OFF) with bounded retry exhaustion for the 2 offline bulbs.
12. **Matter 200-Light Burst & MRP Coexistence:** Stress-tests a 200-light Matter-over-Thread burst with Message Reliability Protocol (MRP) retransmission dynamics concurrently with active Zigbee traffic on shared Channel 15.

---

## Release-Mode Micro-Benchmarks

Verified via `cargo run --release -p virtual-rf-sim -- --bench` (10% warmup, `std::hint::black_box`):

| Benchmark | Latency | Throughput / Notes |
| :--- | ---: | :--- |
| `crc16_ccitt (64B)` | `25.88 ns/op` | `2.47 GB/s` (slice-by-8) |
| `aes_ccm_encrypt (48B Enh-Ack, pre-expanded)` | `713.8 ns/op` | `1.40M frames/s` (RustCrypto `aes` `Aes128Enc` + `zeroize` + `subtle`, `#![no_std]` constant-time) |
| `SourceMatchTable::contains (200 entries, 78% load)` | `5.63 ns/op` | 12-byte Robin Hood `PackedSlot` |
| `BCMATCH -> Enh-Ack ISR path (host CPU)` | `493.2 ns/op` | `2.03M frames/s` |
| `DualCdcBridge HDLC+SPSC roundtrip (64B)` | `614.3 ns/op` | `1.63M frames/s` |
| `StormShaper 20-bulb Groupcast burst (16 groups)` | `298.9 ns/burst` | `14.9 ns/cmd` |
| `VirtualRfMedium 1,000-frame soak (interleaved)` | `0.107 ms/soak` | `9.35M frames/s` |
| `ZigbeeHost Encrypted NWK+APS+ZCL TX+RX roundtrip` | `1,192.0 ns/op` | `839k ops/s` |

---

## Live Dual-Host Docker Bake-Off CLI

Run stock `otbr-agent` + stock `zigbee-herdsman` (`adapter: zoh`) or Zigbee chaos locally via Docker:

```bash
# 1. Run the live stock otbr-agent + Zigbee chaos Docker test
docker build -f docker/Dockerfile.otbr-test -t open-multipan-otbr-test .
docker run --rm --privileged open-multipan-otbr-test

# 2. Run a live dual-host bake-off (stock otbr-agent + stock zigbee-herdsman zoh)
docker build -f docker/Dockerfile.zoh-client -t open-multipan-zoh-client .
# Start otbr-agent with --zigbee-tcp in one terminal, then connect zoh-client over --network=container:
docker run --rm --privileged --name open-multipan-otbr --entrypoint bash open-multipan-otbr-test -c \
  'mkdir -p /run/dbus /var/run/dbus && rm -f /run/dbus/pid /var/run/dbus/pid && (dbus-daemon --system --fork || true) && otbr-agent -I wpan0 -v -d 7 "spinel+hdlc+forkpty:///usr/local/bin/otbr_stdio_bridge?forkpty-arg=--trace&forkpty-arg=--zigbee-tcp=127.0.0.1:19999"'
docker run --rm --network=container:open-multipan-otbr open-multipan-zoh-client
```
