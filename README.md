# Open-MultiPAN

> **Unofficial community firmware, clean-room Rust Multi-PAN architecture, and virtual-RF verification harness for running stock `otbr-agent` (Thread) + stock `zigbee-herdsman` (`adapter: zoh`) / `zigpy-ziggurat` (Zigbee) concurrently on a single same-channel IEEE 802.15.4 radio.**

[![CI](https://github.com/gregoreesmaa/open-multipan/actions/workflows/ci.yml/badge.svg)](https://github.com/gregoreesmaa/open-multipan/actions/workflows/ci.yml)
[![no_std](https://img.shields.io/badge/no__std-firmware%20ready-blue)](#architecture-at-a-glance)
[![RustCrypto](https://img.shields.io/badge/crypto-RustCrypto%20no__std-brightgreen)](#architecture-at-a-glance)
[![License](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-orange)](#license)

> [!WARNING]
> **Unofficial Community Firmware & RF Compliance Disclaimer**
> - **Not affiliated with or endorsed by Nabu Casa.** *Home Assistant* and *Home Assistant Connect ZBT-2* are trademarks of Nabu Casa, Inc.
> - **Do not open Nabu Casa support tickets while running Open-MultiPAN.** Always flash official stock firmware back first ([docs/REVERT_TO_STOCK.md](docs/REVERT_TO_STOCK.md)) and verify whether an issue reproduces on stock firmware before contacting Nabu Casa.
> - **RF / Regulatory Compliance (FCC / CE / ETSI):** Flashing custom radio firmware alters the certified software image of the Connect ZBT-2 (`FCC ID: 2A8ZE04`). You are responsible for keeping transmit power within your local regulatory limits (e.g., `transmit_power: 10` dBm for EU/ETSI or regional FCC limits; note Ch 25/26 edge-band TX caps). Prebuilt `.gbl` binaries also link Silicon Labs Simplicity SDK / RAIL under the Silicon Labs MSLA — see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).

---

## At a Glance: What Works, Requirements & When NOT to Use

| Category | Details |
| :--- | :--- |
| **What Works Today** | Simultaneous stock Home Assistant **OTBR** (`if00` / `IID 0`) + stock **Zigbee2MQTT** (`adapter: zoh`, `if02` / `IID 1`) on a single **Connect ZBT-2** over a shared IEEE 802.15.4 channel (e.g. Ch 15), with zero `cpcd`/`zigbeed` host daemons, per-IID crash isolation, and an unbrickable `< 60 s` revert path to stock firmware. |
| **Requirements** | Home Assistant Connect **ZBT-2** (EFR32MG24 + ESP32-S3), Home Assistant OTBR `3.5.0+`, Zigbee2MQTT `2.14.4+` (`zigbee-herdsman 11.3.0+` with `adapter: zoh`), and **both Thread and Zigbee on the exact same 802.15.4 channel**. |
| **Known Limitations (When NOT to Use)** | • **Same-channel only:** Cannot run Thread on Apple HomePod Ch 25 and Zigbee on Ch 15 simultaneously.<br>• **Hard single-radio ceiling (`< 35–40` total devices):** Above ~35–40 Thread + Zigbee devices, or in congested 2.4 GHz environments, use two separate physical radios on orthogonal channels.<br>• **Hardware scope:** Prebuilt firmware targets **Connect ZBT-2 only** today (not ZBT-1/SkyConnect, Sonoff, or SLZB-06).<br>• **`zoh` maturity:** `zigbee-herdsman`'s `adapter: zoh` (`zigbee-on-host`) is newer than `ember`/`zstack`; expect occasional upstream edge cases and keep backups. |

---

## Live Hardware Proof (Connect ZBT-2, 2026-12-05)

Measured on real Connect ZBT-2 silicon (`open_multipan_zbt2.gbl` + ESP32-S3 Dual-CDC Bridge at **`460,800 bps` `FLOW_CTRL_NONE`**) running stock HA **OTBR 3.5.0** + **Matter Server 9.3.0** + **Zigbee2MQTT 2.14.4 (`adapter: zoh`)** simultaneously on Channel 15:

| Metric | Live Measured Result |
| :--- | :--- |
| **Thread Mesh Health** | **16/16 peer routers** (`LQ In = 3`), **130+ Matter-over-Thread entities** live |
| **Zigbee Network (`zoh`)** | **Online concurrently on Ch 15** (`PAN 0x6c69`, `txPower=10 dBm`), **30+ Zigbee entities** |
| **Steady-State Unicast ACK** | **100%** (8/8 Matter `ping_node`, 6/6 over-the-air `read_attribute` incl. SED, bidirectional Aqara W500 write+readback) |
| **RF Frame Integrity** | **0 `RxErrFcs`** / **0 `RxErrSec`** |
| **MG24 Crash → Dual-IID Recovery** | **`< 50 ms`** proactive dual-IID `LAST_STATUS(RESET_*)` (vs. `10–30 s` host timeout) |
| **Revert to Official Stock Firmware** | **`< 60 s`** via intact Gecko Bootloader + `150 → 300 → 1200` escape hatch (no soldering or case opening) |

---

## Supported vs. Unsupported

| Scenario / Configuration | Status | Notes |
| :--- | :---: | :--- |
| **Connect ZBT-2** (EFR32MG24 + ESP32-S3) | **Supported** | Primary hardware target; Gecko Bootloader untouched |
| **Same-channel** Thread + Zigbee (e.g., both Ch 15) | **Supported** | Enforced by immutable sibling-IID `PhyChan` lock |
| **Stock HA OTBR** (`if00`) + **Zigbee2MQTT `adapter: zoh`** (`if02`) | **Supported** | Configure `adapter: zoh` in `configuration.yaml` (see Quickstart) |
| **ZHA (`zigpy-ziggurat`)** on `if02` | **Experimental** | Verified in Docker E2E; Z2M `zoh` is the primary tested HA path |
| **Cross-channel** MultiPAN (e.g., Apple HomePod Ch 25 + Zigbee Ch 15) | **Unsupported** | Blocked by single-synthesizer physics; use two physical radios |
| **> 40 aggregate devices** or mission-critical locks/heating | **Unsupported** | Use dedicated dual-radio hardware (e.g., ZBT-2 + PoE SLZB-06) |
| **Connect ZBT-1 / SkyConnect / Sonoff / SLZB-06** | **Unsupported** | Different MCU/USB bridge hardware; no prebuilt binaries |
| **Direct Philips Hue Green Power (ZGP)** at coordinator | **Unsupported** | `< 20 ms` `RxOffset` requires a nearby GPPB mains router or Hue Bridge |

---

## Track A: Home Assistant Users (5-Min Flash & Setup)

Ready to try Open-MultiPAN on a Connect ZBT-2? Follow the step-by-step guides:

1. **[docs/QUICKSTART_HOME_ASSISTANT.md](docs/QUICKSTART_HOME_ASSISTANT.md)** — 2-minute Thread + Zigbee backup, two-phase flash order (MG24 `.gbl` → ESP32-S3 merged `.bin`), OTBR `if00` & Zigbee2MQTT `if02` (`adapter: zoh`) setup, `stack_config.json`, optional `storm_shaper.mjs`, and 5-minute verification checklist.
2. **[docs/REVERT_TO_STOCK.md](docs/REVERT_TO_STOCK.md)** — Unbrickable `150 → 300 → 1200` recovery guarantee, links to official Nabu Casa stock firmware releases, and exact 3-step revert commands (`< 60 s`).
3. **[docs/ZBT2_MIGRATION_AND_BSP_GUIDE.md](docs/ZBT2_MIGRATION_AND_BSP_GUIDE.md)** — Production udev rules, 48-hour canary gates, and the 12 audited RF/operational safety boundaries.

---

## The Story: Physics vs. Software

It started with a closed apartment door and a stubborn desk lamp: saying *"Hey Siri, turn off all the lights"* fired 26 parallel commands in 280 ms, saturating a separate Zigbee bridge and leaving one lamp silently stuck on. Looking at an existing **Connect ZBT-2** (EFR32MG24 + ESP32-S3) sitting next to that bridge raised a sharper engineering question: *what actually broke in legacy MultiPAN?*

- **Cross-channel MultiPAN is constrained by physics.** A single half-duplex 2.4 GHz transceiver cannot listen to Channel 15 and Channel 25 simultaneously. Fast channel-hopping causes missed incoming frames, blown Thread 192 µs Enhanced-ACK turnarounds, and corrupted Sleepy End Device (SED) polls.
- **Same-channel MultiPAN struggled primarily because of legacy host/firmware architecture.** Nabu Casa made a completely rational product decision to deprecate legacy `cpcd` + `zigbeed` MultiPAN for mainstream Home Assistant users, where support burden from cross-channel expectations, `cpcd` daemon crashes, and small 16–32 entry hardware source-match tables caused unreliable experiences.

Open-MultiPAN explores a narrower, explicitly bounded design space: **same-channel only**, **zero host-side `cpcd`/`zigbeed`**, **hardware-split dual USB CDC-ACM on the ESP32-S3**, and a **clean-room `#![no_std]` Rust Multi-PAN RCP** (`ieee802154-core`, `esp32s3-bridge`, `multipan-rcp`) backed by audited `#![no_std]` RustCrypto primitives (`aes`, `zeroize`, `subtle`). Stock `otbr-agent` binds to CDC 0 (`IID 0`) and stock `zigbee-herdsman` (`adapter: zoh`) or `zigpy-ziggurat` binds to CDC 1 (`IID 1`), while `crates/zigbee-host` provides the deterministic offline simulation/reference stack and `StormShaper` policy library.

---

## Architectural Comparison: Stock ZBT-2 vs. Open-MultiPAN

Nabu Casa's stock ZBT-2 firmware is intentionally optimized for rock-solid single-protocol operation (Thread **or** Zigbee) with full upstream support. Open-MultiPAN trades single-protocol simplicity and official support for concurrent same-channel operation within a `< 35–40` device envelope:

| Dimension | Stock ZBT-2 Firmware (Single-Protocol / Legacy `cpcd`) | Open-MultiPAN (Same-Channel Dual-CDC) |
| :--- | :--- | :--- |
| **Protocol Concurrency & Isolation** | Single-protocol (recommended by Nabu Casa), or deprecated host `cpcd`/`zigbeed` | Simultaneous **Thread (`IID 0`) + Zigbee (`IID 1`)** on one ZBT-2; zero `cpcd`/`zigbeed`, per-IID `SoftResetIid` fault isolation |
| **Internal MG24 ↔ ESP32-S3 UART** | `460,800 bps` (`FLOW_CTRL_NONE`) | **`460,800 bps` (`FLOW_CTRL_NONE`)** — matches ZBT-2 PCB without HW RTS/CTS so the 16 B MG24 EUSART0 RX FIFO (`347 µs` fill time) stays safely above `~150 µs` RAIL ISR latency (`115,200 bps` Gecko Bootloader) |
| **Radio Crypto, ISR & Source Match** | Vendor stack / SE mailbox crypto, 16–32 entry HW source-match tables | Single-shot hardware DMA **`RADIOAES` CCM\*** (`sli_ccm_zigbee`) + 2-stage dynamic `BCMATCH` (`RAIL_GetRxIncomingPacketInfo`) + explicit NVIC hierarchy (`RAIL=1 > LDMA/EUSART=4`) + 256-slot O(1) Robin Hood `SourceMatchTable` |
| **2.4 GHz RF Coexistence & CSL** | Standard ED CCA, default RX turnaround | **`RAIL_IEEE802154_CCA_MODE_SIGNAL_AND_RSSI`** (avoids Wi-Fi false-busy CCA stalls), `RAIL_RX_OPTION_FAST_RX2RX`, `RAIL_CSMA_CONFIG_SINGLE_CCA` for CSL scheduled TX |
| **ESP32-S3 USB Bridge & Recovery** | Single-CDC transparent bridge | **Dual-core** Core 0 (UART/Spinel) + Core 1 (TinyUSB Dual-CDC), `CFG_TUD_CDC_TX_EPSIZE=512`, `UART_TX_BUF_SIZE=512`, `rx_full=32`/`rx_tout=2`, `UART_ISR_IN_IRAM`, proactive dual-IID `LAST_STATUS(RESET_*)` (**`< 50 ms`** MG24 crash recovery) |
| **MG24 Flash Footprint** | ~275+ KiB OpenThread RCP + NVM3 + heap | **`~110 KiB` MG24 Flash** (zero heap, zero NVM3) |
| **Zigbee Burst & Airtime Shaping** | Standard per-device unicast delivery | Optional **`StormShaper`** Z2M extension (`extensions/z2m-storm-shaper/storm_shaper.mjs`): Groupcast coalescing + staggered verification sweep |

---

## Architecture at a Glance

```mermaid
flowchart TB
    subgraph Host["Host (Linux / Pi 5 / HAOS — Stock Daemons)"]
        OTBR["Stock otbr-agent (IID 0)"]
        Z2M["Stock zigbee-herdsman (adapter: zoh, Z2M)<br/>or zigpy-ziggurat (ZHA) (IID 1)<br/>3,500+ COTS Zigbee devices"]
    end

    subgraph Bridge["ESP32-S3 USB Bridge (ESP-IDF v5.4.1 / no_std spec)"]
        CDC["Dual USB CDC-ACM + HDLC-Lite + SoftResetIid"]
    end

    subgraph Radio["EFR32MG24 802.15.4 RCP MCU (no_std, zero alloc)"]
        RCP["multipan-rcp: BCMATCH Enh-Ack + O(1) SourceMatchTable + CSL TxArbiter"]
        CORE["ieee802154-core: 802.15.4-2015 MAC + RustCrypto AES-128-CCM* + CRC + Multi-IID Spinel"]
    end

    subgraph Sim["Offline Verification & Policy Library (std)"]
        ZH["zigbee-host: Offline Simulation/Reference Stack + StormShaper Policy"]
        VRF["virtual-rf-sim: Half-Duplex Medium + 35 COTS Devices + otbr_stdio_bridge + DLT 195 PCAP"]
    end

    OTBR -->|"Virtual CDC 0 (Spinel IID 0, if00)"| CDC
    Z2M -->|"Virtual CDC 1 (Spinel IID 1, if02)"| CDC
    CDC <-->|"Single HDLC-Lite Link (460,800 bps, FLOW_CTRL_NONE)"| RCP
    RCP --- CORE
    ZH --- CORE
    RCP <-->|"RadioHal Trait"| VRF
```

### The 5 Crates & The Failure Modes They Target

| Crate | Target | What It Does | Failure Mode Addressed |
| :--- | :---: | :--- | :--- |
| **`ieee802154-core`** | `no_std` | IEEE 802.15.4-2015 MAC parser/builder (including Enh-Ack `seq_num_suppression`, `dst_pan_id` compression, and `SecurityLevel` mirroring), constant-time AES-128-CCM\* backed by RustCrypto `aes` (`Aes128Enc`) + `zeroize` + `subtle` (`#![no_std]`), slice-by-8 CRC-16-CCITT, Multi-IID Spinel (`PROP_STREAM_RAW` RX/TX metadata codec) & HDLC-Lite | Closed vendor MAC stacks and timing-leaky software crypto |
| **`esp32s3-bridge`** | `no_std` | Dual virtual USB CDC-ACM multiplexer (`HostPort::Thread` = IID 0, `HostPort::Zigbee` = IID 1) over lock-free SPSC rings with slice-by-4 PPP FCS-16, true dual-core `DualCdcBridge::split()` (`UsbCoreHalf` + `RadioCoreHalf`, `Send`, `!Sync`, zero mutexes), and USB OUT NAK backpressure (`should_nak_usb_out`) | Host-side `cpcd` single-point-of-failure; DTR/RTS drop injects `SoftResetIid` so a Zigbee crash never drops a single Thread frame |
| **`multipan-rcp`** | `no_std` | Promiscuous same-channel RCP with `RadioSpinel::Init()` handshake, `PROP_STREAM_RAW` metadata, `poll_tx_with_spinel` / `build_tx_done_spinel` TX-done/ACK/FPB notifications, mid-frame `BCMATCH` pre-EOF Imm-Ack / encrypted Thread 2015 Enh-Ack + CSL IE, 256-slot Robin Hood `SourceMatchTable`, atomic `RadioHal::transmit_with_cca`, internal CSMA-CA exponential backoff (`xorshift32`), and CSL-aware `TxArbiter` with configurable `csma_guard_us` | Missed 192 µs Enh-Ack deadlines, software CCA-then-TX TOCTOU races, hardware source-match table exhaustion, and local Zigbee coordinator TX trampling Thread CSL windows |
| **`zigbee-host`** | `std` | **Deterministic offline simulation/reference Zigbee 3.0 stack & `StormShaper` policy library** speaking Multi-IID Spinel (`IID 1`): Permit-Join timer, BDB §10.1 Install-Code CRC-16 + MMO-128 derivation, TCLK exchange, router-mediated `Update-Device`, NV `incoming_frame_counters`, ZDO/ZCL codecs, `StormShaper`, `MAX_END_DEVICE_CHILDREN = 0`, `disable_default_response = true` | 20-bulb Siri unicast storms (collapsed into 1 APS Groupcast), chatty default responses (~40% airtime cut), and coordinator "gravity well" SED attachment |
| **`virtual-rf-sim`** | `std` | **Deterministic protocol & scheduling verification harness** (not a substitute for real 2.4 GHz RF/Wi-Fi hardware testing): microsecond half-duplex airtime model, per-receiver spatial-reuse collision detection, CSMA-CA backoff, 35 simulated COTS devices, `otbr_stdio_bridge` (`--zigbee-chaos` and `--zigbee-tcp` for live `otbr-agent` + `zigbee-herdsman` Docker bake-offs), Wireshark `DLT 195` `.pcap` export, and release micro-benchmarks | Shipping unverified protocol, timing-budget, and scheduling logic before real silicon testing |

---

## Track B: Developers & Virtual-RF Benchmarks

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

# 4. Run all 12 end-to-end virtual-RF stress scenarios & export Wireshark .pcap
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

### 12 End-to-End Virtual-RF Stress Scenarios (Channel 15)

`virtual-rf-sim` wires `ZigbeeHost (IID 1)` + `SimThreadHost (IID 0)` → `DualCdcBridge` → `MultipanRcp<SimRadioHal>` → `VirtualRfMedium` across **12 deterministic scenarios** (from 35-device apartment topologies up to 400-node scale):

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
12. **Matter 200-Light Burst & MRP Coexistence:** Stress-tests a 200-light Matter-over-Thread burst with Message Reliability Protocol (MRP) retransmission dynamics concurrently with active Zigbee traffic on shared Channel 15.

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

### Proven Today
- **Live Connect ZBT-2 silicon operation (2026-12-05):** EFR32MG24 `.gbl` + ESP32-S3 Dual-CDC Bridge at **`460,800 bps` (`FLOW_CTRL_NONE`)**, `RADIOAES` CCM\*, 2-stage `BCMATCH`, and simultaneous stock HA OTBR `3.5.0` + Matter `9.3.0` + Zigbee2MQTT `2.14.4` (`adapter: zoh`) on Channel 15.
- **Strict `#![no_std]`, warning-free workspace:** All 5 crates compile cleanly, pass `clippy --all-targets -- -D warnings` and `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` on Linux and Windows CI, and the 3 firmware crates pass strict `--no-default-features` checks.
- **Live stock host interoperability harnesses (`docker/`):** `otbr_stdio_bridge` wires real upstream `otbr-agent` into `DualCdcBridge` + `MultipanRcp` + `VirtualRfMedium`, with `--zigbee-chaos` and `--zigbee-tcp` bake-offs against stock `zigbee-herdsman` (`adapter: zoh`) and `zigpy-ziggurat` (ZHA).
- **Audited constant-time crypto, timing & protocol verification:** AES-128-CCM\* backed by `#![no_std]` RustCrypto `aes` + `zeroize` + `subtle`, `BCMATCH` Enh-Ack + CSL IE generation well inside the 192 µs turnaround budget, `SourceMatchTable` IID isolation, and 12 end-to-end scenarios in `virtual-rf-sim`.

### Explicit Limitations & Architectural Boundaries
- **`virtual-rf-sim` is a deterministic protocol & scheduling verification harness:** It validates state machines, crypto, timing budgets, and arbitration logic deterministically, not real-world multipath or Wi-Fi coexistence.
- **Shared-channel `TxArbiter` scope:** Prevents *local coordinator* TX from trampling Thread CSL windows; autonomous Zigbee routers and end devices transmitting independently on the shared channel still rely on standard IEEE 802.15.4 CSMA-CA.
- **StormShaper Groupcast trade-off:** APS Groupcast is **unacknowledged at L3/L4** — it trades per-bulb ACK certainty for burst relief and pairs with a staggered post-burst verification sweep.

### Remaining Hardware & Integration Work (What's Next)
- **Extended 48-hour COTS soak & oscilloscope sign-off on ZBT-2 silicon:** Complete long-horizon live IKEA/Aqara/Hue/Tuya soak and hardware 802.15.4 sniffer / oscilloscope 192 µs turnaround sign-off.
- **Optional non-EFR32 `RadioHal` targets:** Port `RadioHal` to additional open-datasheet 802.15.4 MCUs such as **ESP32-H2** or **nRF54L15** devkits.

---

## Further Reading & Contributing

- **[docs/QUICKSTART_HOME_ASSISTANT.md](docs/QUICKSTART_HOME_ASSISTANT.md)** — 5-minute Home Assistant flash, OTBR + Z2M `zoh` configuration, and verification checklist.
- **[docs/REVERT_TO_STOCK.md](docs/REVERT_TO_STOCK.md)** — `< 60 s` revert to official Nabu Casa stock ZBT-2 firmware.
- **[ARCHITECTURE.md](ARCHITECTURE.md)** — Deep dive into packet flows, timing budgets, `BCMATCH` Enh-Ack pipeline, and Multi-IID Spinel isolation.
- **[docs/TESTING.md](docs/TESTING.md)** — 5-tier verification pyramid (Rust `no_std`, C99 harnesses, host tooling, real firmware ELF gates, and live Docker E2E).
- **[docs/ZBT2_HARDWARE_REFERENCE.md](docs/ZBT2_HARDWARE_REFERENCE.md)** — Verified ZBT-2 pinout, UART/bootloader recovery protocol, and mandatory Simplicity SDK patches.
- **[docs/ZBT2_MIGRATION_AND_BSP_GUIDE.md](docs/ZBT2_MIGRATION_AND_BSP_GUIDE.md)** — Bare-metal BSP bring-up, HAOS udev import, 48-hour canary gates, and 12 audited safety boundaries.
- **[docs/DEEP_AUDIT_30_RESOLUTIONS.md](docs/DEEP_AUDIT_30_RESOLUTIONS.md)** — 30-item deep shortcoming audit and resolution matrix.
- **[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)** — Source vs. prebuilt binary licensing (MIT/Apache-2.0, Silicon Labs MSLA, ESP-IDF, TinyUSB) and upstream attributions.
- **[CONTRIBUTING.md](CONTRIBUTING.md)** — Test/benchmark gates, upstream etiquette, and `RadioHal` roadmap.

## License

Source code in this repository is dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option. Prebuilt firmware binaries incorporate third-party SDKs under separate terms (including Silicon Labs MSLA for EFR32 `.gbl` images); see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) for full details.
