# Open-MultiPAN

> **A clean-room, zero-dependency Rust architecture & virtual-RF simulation prototype for same-channel Thread + Zigbee Multi-PAN on a single IEEE 802.15.4 radio.**

[![CI](https://github.com/gregoreesmaa/open-multipan/actions/workflows/ci.yml/badge.svg)](https://github.com/gregoreesmaa/open-multipan/actions/workflows/ci.yml)
[![no_std](https://img.shields.io/badge/no__std-firmware%20ready-blue)](#architecture-at-a-glance)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)](#architecture-at-a-glance)
[![License](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-orange)](#license)

---

## The Mystery Behind the Closed Apartment Door

It started with a closed door and a stubborn desk lamp.

Standing in the hallway outside the apartment, I said *"Hey Siri, turn off all the lights."* Half a second later, Apple Home reported every single light was off. Eight point two seconds later, the desk lamp quietly snapped back on in HomeKit — because it had never actually turned off.

Pulling the Home Assistant logs opened a forensic rabbit hole:

1. Apple Home had fired **26 parallel `Off` commands in 280 ms**.
2. **20 of them slammed straight into an IKEA DIRIGERA bridge** at the same instant.
3. The Matter bridge returned an optimistic **`Success (0)`** to HomeKit before the radio even finished trying.
4. Somewhere in the 2.4 GHz Zigbee storm, one unicast packet vanished into the ether, and 8.2 seconds later the bulb's state report politely informed everyone it was still on.

Fixing that led to a much bigger question: I already had a **ZBT-2** (EFR32MG24 + ESP32-S3) running Thread, sitting right next to a separate Zigbee hub. **Why did Nabu Casa officially abandon MultiPAN?** Was running Thread and Zigbee on one 802.15.4 radio actually impossible — killed by physics — or was it killed by closed vendor blobs?

---

## The Plot Twist: Physics vs. Software

The answer turned out to have two very different halves:

- **Cross-channel MultiPAN is killed by physics.** A single half-duplex 2.4 GHz transceiver cannot listen to Channel 15 and Channel 25 at the same time. Fast channel-hopping guarantees you miss incoming frames, blow Thread's 192 µs Enhanced-ACK turnaround, and corrupt Sleepy End Device (SED) polls.
- **Same-channel MultiPAN was killed by software.** When both networks share a single channel (e.g., Channel 15), 250 kbps airtime and 192 µs ACK deadlines are *not* what broke at 20–30 devices. What actually broke was:
  - **Host-side `cpcd` + `zigbeed`:** One daemon crashing over a shared serial pipe drags the sibling protocol down with it, and USB/kernel scheduling jitter starves frame delivery.
  - **Closed `librail` + tiny hardware source-match tables:** Tiny 16–32 entry hardware tables overflow as soon as you mix Thread children and Zigbee sleepy devices, causing wrong Frame Pending Bits (`FPB`) and silent drops.
  - **Unshaped unicast storms:** 20 bulbs getting 20 individual APS unicasts instead of 1 APS Groupcast saturates the shared radio right when Thread needs a CSL window.
  - **High-gain antenna "gravity wells":** A strong coordinator advertising `end_device_capacity = true` sucks sleepy Zigbee sensors away from mains-powered routers, turning the MultiPAN radio into a battery-poll bottleneck.

So instead of accepting *"MultiPAN is dead,"* we built a **clean-room architecture & virtual-RF simulation prototype** in pure, zero-dependency Rust — `#![no_std]` firmware crates, zero heap allocation on the radio and bridge, zero external crates across the entire workspace — without touching a single piece of hardware yet. It is **not** a drop-in wire-compatible replacement for stock `otbr-agent` or ZHA/Zigbee2MQTT today (see the explicit gap list below), but it lets us prove the timing, isolation, and burst-shaping architecture end-to-end in deterministic simulation before bringing up real silicon.

---

## Architecture at a Glance

```mermaid
flowchart TB
    subgraph Host["Host (Linux / Pi 5 — std)"]
        OTBR["OTBR / Thread Host (IID 0)"]
        ZH["zigbee-host (IID 1): StormShaper + MAX_END_DEVICE_CHILDREN=0"]
    end

    subgraph Bridge["ESP32-S3 USB Bridge (no_std, zero alloc)"]
        CDC["esp32s3-bridge: Dual USB CDC-ACM + HDLC-Lite + SoftResetIid"]
    end

    subgraph Radio["802.15.4 RCP MCU (no_std, zero alloc)"]
        RCP["multipan-rcp: BCMATCH Enh-Ack + O(1) SourceMatchTable + CSL TxArbiter"]
        CORE["ieee802154-core: 802.15.4-2015 MAC + AES-128-CCM* + CRC + Multi-IID Spinel"]
    end

    subgraph Sim["Offline Verification Harness (std)"]
        VRF["virtual-rf-sim: Half-Duplex Medium + 35 COTS Devices + DLT 195 PCAP"]
    end

    OTBR -->|"Virtual CDC 0 (Spinel IID 0)"| CDC
    ZH -->|"Virtual CDC 1 (Spinel IID 1)"| CDC
    CDC <-->|"Single HDLC-Lite Link"| RCP
    RCP --- CORE
    ZH --- CORE
    RCP <-->|"RadioHal Trait"| VRF
```

### The 5 Crates & The Failure Modes They Kill

| Crate | Target | What It Does | Failure Mode Killed |
| :--- | :---: | :--- | :--- |
| **`ieee802154-core`** | `no_std` | IEEE 802.15.4-2015 MAC parser/builder (including Enh-Ack `seq_num_suppression`, `dst_pan_id` compression, and `SecurityLevel` mirroring), AES-128-CCM\* (branchless SWAR `MixColumns` + 256-byte S-box LUT; cacheless Cortex-M33 target, hardware AES recommended on cached CPUs), slice-by-4 CRC-16-CCITT, Multi-IID Spinel (`PROP_STREAM_RAW` RX/TX metadata codec, `build_tx_done_spinel`, `SPINEL_STATUS_UNIMPLEMENTED`) & HDLC-Lite | Closed vendor radio/crypto blobs (`librail`, proprietary MAC stacks) |
| **`esp32s3-bridge`** | `no_std` | Dual virtual USB CDC-ACM multiplexer (`HostPort::Thread` = IID 0, `HostPort::Zigbee` = IID 1) over lock-free SPSC rings with true dual-core `DualCdcBridge::split()` (`UsbCoreHalf` + `RadioCoreHalf`, `Send`, `!Sync`, zero mutexes) and USB OUT NAK backpressure (`should_nak_usb_out`) | Host-side `cpcd` single-point-of-failure; DTR/RTS drop injects `SoftResetIid` so a Zigbee crash never drops a single Thread frame |
| **`multipan-rcp`** | `no_std` | Promiscuous same-channel RCP with `RadioSpinel::Init()` handshake (`SPINEL_CAP_CONFIG_RADIO=34`, `SPINEL_CAP_MAC_RAW=513`), `PROP_STREAM_RAW` metadata, `poll_tx_with_spinel` TX-done/ACK/FPB notifications, mid-frame `BCMATCH` pre-EOF Imm-Ack / encrypted Thread 2015 Enh-Ack + CSL IE, 256-slot Robin Hood `SourceMatchTable`, atomic `RadioHal::transmit_with_cca`, internal CSMA-CA exponential backoff (`xorshift32`), and CSL-aware `TxArbiter` with configurable `csma_guard_us` | Missed 192 µs Enh-Ack deadlines, software CCA-then-TX TOCTOU races, hardware source-match table exhaustion, and local Zigbee coordinator TX trampling Thread CSL windows or burning CSMA retries |
| **`zigbee-host`** | `std` | Zigbee 3.0 / PRO coordinator speaking Multi-IID Spinel (`IID 1`): Permit-Join timer, BDB §10.1 Install-Code CRC-16 + MMO-128 derivation, TCLK exchange (`Request-Key`/`Transport-Key`/`Verify-Key`/`Confirm-Key`), router-mediated `Update-Device`, NV `incoming_frame_counters` persistence, ZDO (`Node_Desc_rsp`, `Active_EP_rsp`, `Match_Desc_rsp`), full ZCL data types, fallible `try_encode_into` + `Display`/`Error`, `StormShaper`, `MAX_END_DEVICE_CHILDREN = 0`, `disable_default_response = true` | 20-bulb Siri unicast storms (collapsed into 1 APS Groupcast), chatty default responses (~40% airtime cut), and coordinator "gravity well" SED attachment |
| **`virtual-rf-sim`** | `std` | **Deterministic protocol & scheduling verification harness** (not a substitute for real 2.4 GHz RF/Wi-Fi hardware testing): microsecond half-duplex airtime model, per-receiver spatial-reuse collision detection, CSMA-CA backoff, 35 simulated COTS devices, Wireshark `DLT 195` `.pcap` export, and release micro-benchmarks | Shipping unverified protocol, timing-budget, and scheduling logic before real silicon arrives |

---

## Verified Numbers & Quickstart

### Quickstart

Zero external crate dependencies — `cargo` needs nothing from crates.io:

```bash
# 1. Run all workspace unit, crypto, protocol, commissioning, and end-to-end RF tests
cargo test --workspace

# 2. Verify strict no_std compilation of all three firmware crates
cargo check -p ieee802154-core -p esp32s3-bridge -p multipan-rcp --no-default-features

# 3. Verify formatting, clippy, and rustdoc with warnings denied
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

# 4. Run the end-to-end 35-device virtual-RF stress scenarios & export Wireshark .pcap
cargo run --release -p virtual-rf-sim

# 5. Run the release-mode micro-benchmark suite (10% warmup, std::hint::black_box)
cargo run --release -p virtual-rf-sim -- --bench
```

### 5 End-to-End Virtual-RF Stress Scenarios (35 Devices, Channel 15)

`virtual-rf-sim` wires `ZigbeeHost (IID 1)` + `SimThreadHost (IID 0)` → `DualCdcBridge` → `MultipanRcp<SimRadioHal>` → `VirtualRfMedium` → **35 simulated devices** (20 IKEA Zigbee bulbs, 10 Thread KAJPLATS nodes, 5 Sleepy End Devices):

1. **Siri 20-Bulb + 10-Thread Burst:** Fires 20 Zigbee `Off` commands and 10 encrypted Thread `Off` commands simultaneously. All **20/20 Zigbee bulbs** collapse into **1 APS Groupcast**; **10/10 Thread nodes** turn off with **10/10 Enh-Acks** and **0 RF collisions**.
2. **Zigbee Crash & Hot-Restart:** Drops Zigbee USB CDC DTR/RTS mid-Thread traffic. `DualCdcBridge` injects `SoftResetIid`, wiping only Zigbee queues and source-match entries; **Thread loses 0/8 frames** and Zigbee hot-restarts cleanly with monotonic frame counters.
3. **SED Poll Storm & 192 µs Enh-Ack:** Runs 2006 Imm-Ack and 2015 Enh-Ack sleepy polls plus Thread uplinks. Every ACK lands strictly at `rx_end_us + 192 µs` with **0 FPB mismatches**, **0 CCM\* errors**, and exact IEEE 802.15.4-2015 §7.4.2.3 CSL Phase calculation.
4. **CSL Window Protection & PCAP Export:** Reserves a Thread CSL window while Zigbee bulk traffic is queued. Zigbee defers locally (`DeferredLocal`) with **0 CSMA retries burned**, Thread transmits cleanly inside the window, and the full on-air trace exports to `target/sim_capture.pcap` (`LINKTYPE_IEEE802_15_4_WITHFCS = 195`) — open it directly in Wireshark.
5. **Multi-Hop Relay & Hidden-Node:** Blocks direct RF between the RCP (`MAX_END_DEVICE_CHILDREN = 0`) and a distant sleepy sensor so a mains-powered Zigbee router relays the encrypted `ReportAttributes` hop-by-hop with 192 µs MAC Imm-Ack and hop-accurate `short_to_ieee` tracking, then blocks RF between two Thread nodes to reproduce a real hidden-node collision at the RCP.

### Release-Mode Micro-Benchmarks

Verified via `cargo run --release -p virtual-rf-sim -- --bench`:

| Benchmark | Latency | Throughput / Notes |
| :--- | ---: | :--- |
| `crc16_ccitt (64B)` | `25.88 ns/op` | `2.47 GB/s` (slice-by-4) |
| `aes_ccm_encrypt (48B Enh-Ack, pre-expanded)` | `713.8 ns/op` | `1.40M frames/s` (branchless SWAR `MixColumns` + 256B S-box LUT, 2-way interleaved) |
| `SourceMatchTable::contains (200 entries, 78% load)` | `5.63 ns/op` | 12-byte Robin Hood `PackedSlot` |
| `BCMATCH -> Enh-Ack ISR path (host CPU)` | `493.2 ns/op` | `2.03M frames/s` |
| `DualCdcBridge HDLC+SPSC roundtrip (64B)` | `614.3 ns/op` | `1.63M frames/s` |
| `StormShaper 20-bulb Groupcast burst (16 groups)` | `298.9 ns/burst` | `14.9 ns/cmd` |
| `VirtualRfMedium 1,000-frame soak (interleaved)` | `0.107 ms/soak` | `9.35M frames/s` |
| `ZigbeeHost Encrypted NWK+APS+ZCL TX+RX roundtrip` | `1,192.0 ns/op` | `839k ops/s` |

---

## Honest Status: What's Done vs. What's Next

No hype, no vaporware — Open-MultiPAN is a **clean-room architecture & virtual-RF simulation prototype**, not a drop-in replacement for stock `otbr-agent`, ZHA, or Zigbee2MQTT today. Here is where it actually stands:

### Proven Offline Today
- **Zero-dependency, warning-free workspace:** All 5 crates compile cleanly with zero external dependencies, pass `clippy --all-targets -- -D warnings` and `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` on both Linux and Windows CI, and the 3 firmware crates pass strict `--no-default-features` (`#![no_std]`) checks.
- **OpenThread Spinel & 802.15.4-2015 Enh-Ack wire building blocks (offline-verified):** `RadioSpinel::Init()` handshake (`SPINEL_CAP_CONFIG_RADIO=34`, `SPINEL_CAP_MAC_RAW=513`), `SPINEL_STATUS_UNIMPLEMENTED` on unknown properties, `PROP_STREAM_RAW` RX/TX metadata codec, `poll_tx_with_spinel` / `build_tx_done_spinel` TX-done / ACK / FPB notifications, and IEEE 802.15.4-2015 Enh-Ack `seq_num_suppression`, `dst_pan_id` compression, and `SecurityLevel` mirroring. Verified offline against simulated hosts — not yet tested against live `otbr-agent` on silicon.
- **Zigbee 3.0 commissioning & stack hardening:** Permit-Join timer enforcement, official BDB §10.1 Install-Code CRC-16 + AES-MMO-128 link-key derivation, full TCLK exchange (`Request-Key`/`Transport-Key`/`Verify-Key`/`Confirm-Key`), router-mediated `Update-Device` handling, NV `incoming_frame_counters` export/restore, ZDO (`Node_Desc_rsp`, `Active_EP_rsp`, `Match_Desc_rsp`), full ZCL data types, and fallible `try_encode_into` with `Display`/`Error`.
- **True dual-core bridge & hardware-grade radio arbitration:** `DualCdcBridge::split()` yields independent `UsbCoreHalf` and `RadioCoreHalf` (`Send`, `!Sync`, zero mutexes) with USB OUT NAK backpressure (`should_nak_usb_out`). `multipan-rcp` uses atomic `RadioHal::transmit_with_cca`, an internal CSMA-CA exponential backoff timer (`xorshift32`), and configurable `csma_guard_us` CSL window protection.
- **Crypto, timing & protocol verification:** AES-128-CCM\* (FIPS-197 & IEEE 802.15.4 Annex C vectors) + tamper/replay rejection, volatile key zeroization, `BCMATCH` Enh-Ack + CSL IE generation well inside the 192 µs turnaround budget, `SourceMatchTable` IID isolation, `StormShaper` coalescing/throttling, and end-to-end 35-device scenarios in `virtual-rf-sim`.

### Explicit Limitations & Architectural Boundaries
- **`virtual-rf-sim` is a deterministic protocol & scheduling verification harness:** It validates state machines, crypto, timing budgets, spatial-reuse collision rules, and arbitration logic deterministically, but it is **not** a substitute for real 2.4 GHz RF, multipath, capture-effect, or Wi-Fi coexistence testing on hardware.
- **Shared-channel `TxArbiter` scope:** Same-channel MultiPAN `TxArbiter` prevents *local coordinator* TX from trampling Thread CSL windows; autonomous Zigbee routers and end devices transmitting independently on the shared channel still rely on standard IEEE 802.15.4 CSMA-CA.
- **StormShaper Groupcast trade-off:** APS Groupcast is **unacknowledged at L3/L4** — it trades per-bulb ACK certainty for massive burst relief on the shared 2.4 GHz channel, and pairs best with a staggered post-burst verification sweep for stubborn bulbs.

### Remaining Hardware & Integration Work (What's Next)
- **Bare-metal silicon bring-up:** Implementing `RadioHal` on an open-datasheet chip (~$10 **ESP32-H2** or **nRF54L15** devkit, or EFR32MG24) wired to real radio registers, binding the chip's dedicated **hardware AES-ECB peripheral** behind the cipher boundary, connecting `esp32s3-bridge`'s split `UsbCoreHalf`/`RadioCoreHalf` to TinyUSB / `embassy-usb` dual CDC-ACM + UART DMA, and verifying the 192 µs `BCMATCH` → Enh-Ack turnaround on an oscilloscope / hardware sniffer.
- **Host ZHA / Z2M adapter:** Bridging `zigbee-host` into Home Assistant's **ZHA (`zigpy`)** or **Zigbee2MQTT (`zigbee-herdsman`)** alongside stock `otbr-agent`.
- **Live COTS RF soak-testing:** Soak-testing real IKEA, Aqara, Hue, and Tuya firmware quirks under a live Wireshark 802.15.4 sniffer across multi-day Thread + Zigbee workloads.

---

## Further Reading & Contributing

- **[ARCHITECTURE.md](ARCHITECTURE.md)** — Deep dive into packet flows, timing budgets, `BCMATCH` Enh-Ack pipeline, and Multi-IID Spinel isolation.
- **[CONTRIBUTING.md](CONTRIBUTING.md)** — How to run the test/benchmark gates, submit PRs, or help bring up the first ESP32-H2 / nRF54L15 `RadioHal` target.

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
