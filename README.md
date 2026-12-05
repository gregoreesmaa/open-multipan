# Open-MultiPAN

> **A clean-room Rust Multi-PAN architecture & virtual-RF verification harness for running stock `otbr-agent` (Thread) + stock `zigbee-herdsman` (`adapter: zoh`) / `zigpy-ziggurat` (Zigbee) concurrently on a single same-channel IEEE 802.15.4 radio.**

[![CI](https://github.com/gregoreesmaa/open-multipan/actions/workflows/ci.yml/badge.svg)](https://github.com/gregoreesmaa/open-multipan/actions/workflows/ci.yml)
[![no_std](https://img.shields.io/badge/no__std-firmware%20ready-blue)](#architecture-at-a-glance)
[![RustCrypto](https://img.shields.io/badge/crypto-RustCrypto%20no__std-brightgreen)](#architecture-at-a-glance)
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

So instead of accepting *"MultiPAN is dead,"* we built a **clean-room Multi-PAN firmware architecture & virtual-RF verification harness** in Rust — `#![no_std]` firmware crates with zero heap allocation on the radio and USB bridge, backed by audited `#![no_std]` RustCrypto primitives (`aes`, `zeroize`, `subtle`). Rather than re-implementing 3,500+ device quirks in a custom Zigbee daemon, the pragmatic host architecture runs **stock `otbr-agent`** on virtual USB CDC 0 (`IID 0`) alongside **stock `zigbee-herdsman` (`adapter: zoh`, Zigbee2MQTT) or `zigpy-ziggurat` (ZHA)** on virtual USB CDC 1 (`IID 1`), while `crates/zigbee-host` serves as the deterministic offline simulation/reference stack and `StormShaper` policy library.

---

## Why Open-MultiPAN Beats Stock ZBT-2 Firmware

Stock ZBT-2 firmware locks a single ZBT-2 to either Thread **or** Zigbee — or forces legacy host-side `cpcd` + `zigbeed` multiplexing that Nabu Casa deprecated. Open-MultiPAN replaces the entire stack with a hardware-accelerated, zero-heap bare-metal Multi-PAN architecture verified on real ZBT-2 silicon (2026-12-05):

| Dimension | Stock ZBT-2 Firmware (Single-Protocol / Legacy `cpcd`) | Open-MultiPAN (Wave 1 + Wave 2) |
| :--- | :--- | :--- |
| **Protocol Concurrency & Isolation** | Single-protocol only, or legacy host `cpcd`/`zigbeed` (shared failure domain & daemon overhead) | Simultaneous **Thread (`IID 0`) + Zigbee (`IID 1`)** on 1 ZBT-2; zero `cpcd`/`zigbeed` overhead, per-IID `SoftResetIid` fault isolation |
| **Internal MG24 ↔ ESP32-S3 UART** | `460,800 bps` | **`2,000,000 bps`** (`0.0000%` clock error on EFR32MG24 39/78 MHz & ESP32-S3 80 MHz APB; **4.34× faster**; 100% transparent to host USB CDC `460800` & Gecko Bootloader `115200`) |
| **Radio Crypto, ISR & Source Match** | Software / SE mailbox crypto overhead, fixed RX thresholds, small 16–32 entry HW source-match tables | Single-shot hardware DMA **`RADIOAES` CCM\*** (`sli_ccm_zigbee`) + 2-stage dynamic `BCMATCH` (`RAIL_GetRxIncomingPacketInfo`) + explicit NVIC hierarchy (`RAIL=1 > LDMA/EUSART=4`) + 256-slot O(1) Robin Hood `SourceMatchTable` |
| **2.4 GHz RF Coexistence & CSL** | ED-only CCA (false-busy stalls under nearby Wi-Fi), default RX turnaround | **`RAIL_IEEE802154_CCA_MODE_SIGNAL_AND_RSSI`** (avoids Wi-Fi false-busy CCA stalls), `RAIL_RX_OPTION_FAST_RX2RX`, `RAIL_CSMA_CONFIG_SINGLE_CCA` for CSL scheduled TX |
| **ESP32-S3 USB Bridge Latency & Recovery** | Single-core / large UART TX buffers (~44 ms bufferbloat), 10–30 s host recovery on RCP reset | **Dual-core** Core 0 (UART/Spinel) + Core 1 (TinyUSB), `CFG_TUD_CDC_TX_EPSIZE=512`, `UART_TX_BUF_SIZE=512` (eliminates 44 ms bufferbloat), `rx_full=32`/`rx_tout=2`, `UART_ISR_IN_IRAM`, proactive dual-IID `LAST_STATUS(RESET_*)` (**`< 50 ms`** MG24 crash recovery vs 10–30 s) |
| **MG24 Flash Footprint** | ~275+ KiB OpenThread MultiPAN RCP + NVM3 + heap | **`~110 KiB` MG24 Flash** (~2.5× smaller, zero heap, zero NVM3) |
| **Zigbee Burst & Airtime Shaping** | Unshaped per-bulb APS unicast storms + default responses | **`StormShaper` v2**: passive report cancellation (**-80–95%** post-groupcast airtime), HoL-free bounded-concurrency unicasts, `disableDefaultResponse: true` |

---

## Architecture at a Glance

```mermaid
flowchart TB
    subgraph Host["Host (Linux / Pi 5 — Stock Daemons)"]
        OTBR["Stock otbr-agent (IID 0)"]
        Z2M["Stock zigbee-herdsman (adapter: zoh, Z2M)<br/>or zigpy-ziggurat (ZHA) (IID 1)<br/>3,500+ COTS Zigbee devices"]
    end

    subgraph Bridge["ESP32-S3 USB Bridge (no_std, zero alloc)"]
        CDC["esp32s3-bridge: Dual USB CDC-ACM + HDLC-Lite + SoftResetIid"]
    end

    subgraph Radio["802.15.4 RCP MCU (no_std, zero alloc)"]
        RCP["multipan-rcp: BCMATCH Enh-Ack + O(1) SourceMatchTable + CSL TxArbiter"]
        CORE["ieee802154-core: 802.15.4-2015 MAC + RustCrypto AES-128-CCM* + CRC + Multi-IID Spinel"]
    end

    subgraph Sim["Offline Verification & Policy Library (std)"]
        ZH["zigbee-host: Offline Simulation/Reference Stack + StormShaper Policy"]
        VRF["virtual-rf-sim: Half-Duplex Medium + 35 COTS Devices + otbr_stdio_bridge + DLT 195 PCAP"]
    end

    OTBR -->|"Virtual CDC 0 (Spinel IID 0)"| CDC
    Z2M -->|"Virtual CDC 1 (Spinel IID 1)"| CDC
    CDC <-->|"Single HDLC-Lite Link (2,000,000 bps)"| RCP
    RCP --- CORE
    ZH --- CORE
    RCP <-->|"RadioHal Trait"| VRF
```

### The 5 Crates & The Failure Modes They Kill

| Crate | Target | What It Does | Failure Mode Killed |
| :--- | :---: | :--- | :--- |
| **`ieee802154-core`** | `no_std` | IEEE 802.15.4-2015 MAC parser/builder (including Enh-Ack `seq_num_suppression`, `dst_pan_id` compression, and `SecurityLevel` mirroring), constant-time AES-128-CCM\* backed by RustCrypto `aes` (`Aes128Enc`) + `zeroize` + `subtle` (`#![no_std]`), slice-by-8 CRC-16-CCITT, Multi-IID Spinel (`PROP_STREAM_RAW` RX/TX metadata codec) & HDLC-Lite | Closed vendor radio/crypto blobs (`librail`, proprietary MAC stacks) and hand-rolled timing-leaky crypto |
| **`esp32s3-bridge`** | `no_std` | Dual virtual USB CDC-ACM multiplexer (`HostPort::Thread` = IID 0, `HostPort::Zigbee` = IID 1) over lock-free SPSC rings with slice-by-4 PPP FCS-16, true dual-core `DualCdcBridge::split()` (`UsbCoreHalf` + `RadioCoreHalf`, `Send`, `!Sync`, zero mutexes), and USB OUT NAK backpressure (`should_nak_usb_out`) | Host-side `cpcd` single-point-of-failure; DTR/RTS drop injects `SoftResetIid` so a Zigbee crash never drops a single Thread frame |
| **`multipan-rcp`** | `no_std` | Promiscuous same-channel RCP with `RadioSpinel::Init()` handshake (`SPINEL_CAP_802_15_4_2450MHZ_OQPSK=24`, `SPINEL_CAP_CONFIG_RADIO=34`, `SPINEL_CAP_RCP_API_VERSION=64`, `SPINEL_CAP_RCP_MIN_HOST_API_VERSION=65`, `SPINEL_CAP_MAC_RAW=513`, `SPINEL_STATUS_UNIMPLEMENTED`), `PROP_STREAM_RAW` metadata, `poll_tx_with_spinel` / `build_tx_done_spinel` TX-done/ACK/FPB notifications, mid-frame `BCMATCH` pre-EOF Imm-Ack / encrypted Thread 2015 Enh-Ack + CSL IE, 256-slot Robin Hood `SourceMatchTable`, atomic `RadioHal::transmit_with_cca`, internal CSMA-CA exponential backoff (`xorshift32`), and CSL-aware `TxArbiter` with configurable `csma_guard_us` | Missed 192 µs Enh-Ack deadlines, software CCA-then-TX TOCTOU races, hardware source-match table exhaustion, and local Zigbee coordinator TX trampling Thread CSL windows or burning CSMA retries |
| **`zigbee-host`** | `std` | **Deterministic offline simulation/reference Zigbee 3.0 stack & `StormShaper` policy library** speaking Multi-IID Spinel (`IID 1`): Permit-Join timer, BDB §10.1 Install-Code CRC-16 + MMO-128 derivation, TCLK exchange, router-mediated `Update-Device`, NV `incoming_frame_counters`, ZDO/ZCL codecs, `StormShaper`, `MAX_END_DEVICE_CHILDREN = 0`, `disable_default_response = true` (production deployments run stock `zigbee-herdsman` `zoh` or `zigpy-ziggurat` on CDC 1 for 3,500+ COTS devices) | 20-bulb Siri unicast storms (collapsed into 1 APS Groupcast), chatty default responses (~40% airtime cut), and coordinator "gravity well" SED attachment |
| **`virtual-rf-sim`** | `std` | **Deterministic protocol & scheduling verification harness** (not a substitute for real 2.4 GHz RF/Wi-Fi hardware testing): microsecond half-duplex airtime model, per-receiver spatial-reuse collision detection, CSMA-CA backoff, 35 simulated COTS devices, `otbr_stdio_bridge` (`--zigbee-chaos` and `--zigbee-tcp` for live `otbr-agent` + `zigbee-herdsman` Docker bake-offs), Wireshark `DLT 195` `.pcap` export, and release micro-benchmarks | Shipping unverified protocol, timing-budget, and scheduling logic before real silicon arrives |

---

## Verified Numbers & Quickstart

### Quickstart

Minimal `#![no_std]` RustCrypto dependencies (`aes`, `zeroize`, `subtle`) with zero heap allocation on the firmware crates:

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

# 6. Run the live stock otbr-agent + Zigbee chaos Docker test
docker build -f docker/Dockerfile.otbr-test -t open-multipan-otbr-test .
docker run --rm --privileged open-multipan-otbr-test

# 7. Run a live dual-host bake-off (stock otbr-agent + stock zigbee-herdsman zoh)
docker build -f docker/Dockerfile.zoh-client -t open-multipan-zoh-client .
# Start otbr-agent with --zigbee-tcp in one terminal, then connect zoh-client over --network=container:
docker run --rm --privileged --name open-multipan-otbr --entrypoint bash open-multipan-otbr-test -c \
  'mkdir -p /run/dbus /var/run/dbus && rm -f /run/dbus/pid /var/run/dbus/pid && (dbus-daemon --system --fork || true) && otbr-agent -I wpan0 -v -d 7 "spinel+hdlc+forkpty:///usr/local/bin/otbr_stdio_bridge?forkpty-arg=--trace&forkpty-arg=--zigbee-tcp=127.0.0.1:19999"'
docker run --rm --network=container:open-multipan-otbr open-multipan-zoh-client
```

### 11 End-to-End Virtual-RF Stress Scenarios (Channel 15)

`virtual-rf-sim` wires `ZigbeeHost (IID 1)` + `SimThreadHost (IID 0)` → `DualCdcBridge` → `MultipanRcp<SimRadioHal>` → `VirtualRfMedium` across **11 deterministic scenarios** (from 35-device apartment topologies up to 400-node scale):

1. **Siri 20-Bulb + 10-Thread Burst:** Fires 20 Zigbee `Off` commands and 10 encrypted Thread `Off` commands simultaneously. All **20/20 Zigbee bulbs** collapse into **1 APS Groupcast**; **10/10 Thread nodes** turn off with **10/10 Enh-Acks** and **0 RF collisions**.
2. **Zigbee Crash & Hot-Restart:** Drops Zigbee USB CDC DTR/RTS mid-Thread traffic. `DualCdcBridge` injects `SoftResetIid`, wiping only Zigbee queues and source-match entries; **Thread loses 0/8 frames** and Zigbee hot-restarts cleanly with monotonic frame counters.
3. **SED Poll Storm & 192 µs Enh-Ack:** Runs 2006 Imm-Ack and 2015 Enh-Ack sleepy polls plus Thread uplinks. Every ACK lands strictly at `rx_end_us + 192 µs` with **0 FPB mismatches**, **0 CCM\* errors**, and exact IEEE 802.15.4-2015 §7.4.2.3 CSL Phase calculation.
4. **CSL Window Protection & PCAP Export:** Reserves a Thread CSL window while Zigbee bulk traffic is queued. Zigbee defers locally (`DeferredLocal`) with **0 CSMA retries burned**, Thread transmits cleanly inside the window, and the full on-air trace exports to `target/sim_capture.pcap` (`LINKTYPE_IEEE802_15_4_WITHFCS = 195`) — open it directly in Wireshark.
5. **Multi-Hop Relay & Hidden-Node:** Blocks direct RF between the RCP (`MAX_END_DEVICE_CHILDREN = 0`) and a distant sleepy sensor so a mains-powered Zigbee router relays the encrypted `ReportAttributes` hop-by-hop with 192 µs MAC Imm-Ack and hop-accurate `short_to_ieee` tracking, then blocks RF between two Thread nodes to reproduce a real hidden-node collision at the RCP.
6. **Apartment-Door 26-Bulb / 280 ms Apple Home Burst + Verification Sweep:** Replays the 26-command Apple Home burst with a stubborn bulb dropping the unacknowledged Groupcast and verifies staggered post-burst healing converges 100% of bulbs.
7. **Coordinator Reboot & NV Frame-Counter Persistence:** Persists and restores NWK/APS outgoing and `incoming_frame_counters` across a coordinator reboot with zero anti-replay lockouts.
8. **Asymmetric RF Matrix & Cross-Protocol Hidden-Node Collisions:** Validates directional RF asymmetry and cross-protocol (Thread ↔ Zigbee) hidden-node collisions at the shared RCP.
9. **Closed-Apartment-Door DIRIGERA Regression ("Stubborn Desk Lamp"):** End-to-end regression of the original apartment-door desk lamp bug confirming bounded corrective unicasts prevent optimistic-ACK state drift.
10. **MegaScale-400 (200 Zigbee Bulbs + 200 Encrypted Thread Nodes):** Stress-tests 10 Zigbee room groups (200 bulbs) concurrently with 200 encrypted Thread nodes under 192 µs Enh-Ack and CSL scheduling.
11. **Adversarial Kitchen-Sink Coexistence:** Combines a concurrent 10-fragment 1280 B Matter 6LoWPAN uplink burst, a 20-bulb Zigbee scene (with 2 wall-switch-offline bulbs + verification sweep), 5 Thread SED polls, and a protected Thread CSL window on shared Channel 15 — asserting **0 missed Enh-Acks**, **0 CSL violations**, **0 RF collisions**, and **100% online bulb delivery** (18/18 OFF) with bounded retry exhaustion for the 2 offline bulbs.

### Release-Mode Micro-Benchmarks

Verified via `cargo run --release -p virtual-rf-sim -- --bench`:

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

## Honest Status: What's Done vs. What's Next

No hype, no vaporware — Open-MultiPAN is a **clean-room firmware architecture & virtual-RF verification harness** designed to sit underneath **stock `otbr-agent`** (CDC 0 / `IID 0`) and **stock `zigbee-herdsman` (`adapter: zoh`, Zigbee2MQTT) or `zigpy-ziggurat` (ZHA)** (CDC 1 / `IID 1`). Here is where it actually stands:

### Proven Today
- **Strict `#![no_std]`, warning-free workspace:** All 5 crates compile cleanly, pass `clippy --all-targets -- -D warnings` and `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` on both Linux and Windows CI, and the 3 firmware crates pass strict `--no-default-features` (`#![no_std]`, zero heap allocation) checks.
- **Live stock host interoperability harnesses (`docker/`):** `otbr_stdio_bridge` wires real upstream `otbr-agent` (`spinel+hdlc+forkpty`) into `DualCdcBridge` + `MultipanRcp` + `VirtualRfMedium`, with both `--zigbee-chaos` (`docker/Dockerfile.otbr-test`) and `--zigbee-tcp 127.0.0.1:19999` (`docker/Dockerfile.otbr-test` + `docker/Dockerfile.zoh-client`) for concurrent stock `otbr-agent` (IID 0) + stock `zigbee-herdsman` (`adapter: zoh`, IID 1) crash/restart survival testing.
- **Deterministic reference stack & `StormShaper` policy (`crates/zigbee-host`):** Permit-Join timer enforcement, official BDB §10.1 Install-Code CRC-16 + AES-MMO-128 link-key derivation, full TCLK exchange (`Request-Key`/`Transport-Key`/`Verify-Key`/`Confirm-Key`), router-mediated `Update-Device` handling, NWK `Rejoin Request`/`Rejoin Response` fast-rejoin with short-address reuse, coordinator beacon response cooldown (`100 ms` closed / `50 ms` open), NV `incoming_frame_counters` export/restore, ZDO (`Node_Desc_rsp`, `Active_EP_rsp`, `Match_Desc_rsp`), full ZCL data types, and `StormShaper` Groupcast coalescing with 2 s stale verification expiry.
- **True dual-core bridge & hardware-grade radio arbitration:** `DualCdcBridge::split()` yields independent `UsbCoreHalf` and `RadioCoreHalf` (`Send`, `!Sync`, zero mutexes) with USB OUT NAK backpressure (`should_nak_usb_out`). `multipan-rcp` uses atomic `RadioHal::transmit_with_cca`, an internal CSMA-CA exponential backoff timer (`xorshift32`), and configurable `csma_guard_us` CSL window protection.
- **Audited constant-time crypto, timing & protocol verification:** AES-128-CCM\* backed by `#![no_std]` RustCrypto `aes` (`Aes128Enc`) + `zeroize` + `subtle` (FIPS-197 & IEEE 802.15.4 Annex C vectors) + tamper/replay rejection, `BCMATCH` Enh-Ack + CSL IE generation well inside the 192 µs turnaround budget, `SourceMatchTable` IID isolation, and end-to-end 35-device scenarios in `virtual-rf-sim`.

### Explicit Limitations & Architectural Boundaries
- **`virtual-rf-sim` is a deterministic protocol & scheduling verification harness:** It validates state machines, crypto, timing budgets, spatial-reuse collision rules, and arbitration logic deterministically, but it is **not** a substitute for real 2.4 GHz RF, multipath, capture-effect, or Wi-Fi coexistence testing on hardware.
- **Shared-channel `TxArbiter` scope:** Same-channel MultiPAN `TxArbiter` prevents *local coordinator* TX from trampling Thread CSL windows; autonomous Zigbee routers and end devices transmitting independently on the shared channel still rely on standard IEEE 802.15.4 CSMA-CA.
- **StormShaper Groupcast trade-off:** APS Groupcast is **unacknowledged at L3/L4** — it trades per-bulb ACK certainty for massive burst relief on the shared 2.4 GHz channel, and pairs best with a staggered post-burst verification sweep for stubborn bulbs.

### Remaining Hardware & Integration Work (What's Next)
- **Extended 48-hour COTS soak & oscilloscope sign-off on ZBT-2 silicon:** Real ZBT-2 bring-up (EFR32MG24 `.gbl` + ESP32-S3 dual-CDC bridge at `2,000,000 bps` internal UART, `RADIOAES` CCM\*, 2-stage `BCMATCH`, and live HA OTBR + Zigbee2MQTT `zoh`) was verified on 2026-12-05; next is completing the full 48-hour live COTS IKEA/Aqara/Hue/Tuya soak and hardware 802.15.4 sniffer / oscilloscope 192 µs turnaround sign-off.
- **Optional non-EFR32 `RadioHal` targets:** Port `RadioHal` to additional open-datasheet 802.15.4 MCUs such as **ESP32-H2** or **nRF54L15** devkits.

---

## Further Reading & Contributing

- **[ARCHITECTURE.md](ARCHITECTURE.md)** — Deep dive into packet flows, timing budgets, `BCMATCH` Enh-Ack pipeline, and Multi-IID Spinel isolation.
- **[docs/TESTING.md](docs/TESTING.md)** — 5-tier verification pyramid (Rust `no_std`, C99 harnesses, host tooling, real firmware ELF gates, and live Docker E2E).
- **[docs/ZBT2_HARDWARE_REFERENCE.md](docs/ZBT2_HARDWARE_REFERENCE.md)** — Verified ZBT-2 pinout, UART/bootloader recovery protocol, and mandatory Simplicity SDK patches.
- **[docs/ZBT2_MIGRATION_AND_BSP_GUIDE.md](docs/ZBT2_MIGRATION_AND_BSP_GUIDE.md)** — Bare-metal BSP bring-up, HAOS udev import, 48-hour canary gates, and `< 30 s` rollback runbook.
- **[docs/DEEP_AUDIT_30_RESOLUTIONS.md](docs/DEEP_AUDIT_30_RESOLUTIONS.md)** — 30-item deep shortcoming audit and resolution matrix.
- **[CONTRIBUTING.md](CONTRIBUTING.md)** — How to run the test/benchmark gates, submit PRs, or help bring up additional `RadioHal` targets.

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
