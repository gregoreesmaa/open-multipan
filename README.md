# Open-MultiPAN

> Run **Thread (OpenThread Border Router)** and **Zigbee 3.0 (Home Assistant ZHA or Zigbee2MQTT)** simultaneously on a single **Home Assistant Connect ZBT-2** — no `cpcd` daemon, no custom HA add-ons, dual-OTA rollback protection, and `< 60 s` unbrickable revert to stock.

[![Release](https://img.shields.io/badge/release-v0.1.0-blue)](https://github.com/gregoreesmaa/open-multipan/releases/tag/v0.1.0)
[![CI](https://github.com/gregoreesmaa/open-multipan/actions/workflows/ci.yml/badge.svg)](https://github.com/gregoreesmaa/open-multipan/actions/workflows/ci.yml)
[![Firmware Build](https://github.com/gregoreesmaa/open-multipan/actions/workflows/firmware-build.yml/badge.svg)](https://github.com/gregoreesmaa/open-multipan/actions/workflows/firmware-build.yml)
[![Hardware](https://img.shields.io/badge/hardware-Connect%20ZBT--2-teal)](#hardware--software-compatibility-matrix)
[![no_std](https://img.shields.io/badge/no__std-firmware%20ready-blue)](#architecture-at-a-glance)
[![RustCrypto](https://img.shields.io/badge/crypto-RustCrypto%20no__std-brightgreen)](#architecture-at-a-glance)
[![License](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-orange)](#license)

> [!WARNING]
> **Unofficial Community Firmware & RF Compliance Disclaimer**
> - **Not affiliated with or endorsed by Nabu Casa.** *Home Assistant* and *Home Assistant Connect ZBT-2* are trademarks of Nabu Casa, Inc.
> - **Do not open Nabu Casa support tickets while running Open-MultiPAN.** Always flash official stock firmware back first ([docs/REVERT_TO_STOCK.md](docs/REVERT_TO_STOCK.md)) and verify whether an issue reproduces on stock firmware before contacting Nabu Casa.
> - **RF / Regulatory Compliance (FCC / CE / ETSI):** Flashing custom radio firmware alters the certified software image of the Connect ZBT-2 (`FCC ID: 2A8ZE04`, `4.16 dBi` dipole). Open-MultiPAN enforces a built-in region-aware conducted TX power ceiling (**`<= 6 dBm`** EU/ETSI & default `~10 dBm` EIRP, **`<= 8 dBm`** US/FCC, **`<= 0 dBm`** on Ch 26 band-edge), keeps standard Mode 1 LBT/CCA (`-75 dBm`), and uses ZBT-2's factory crystal `CTUNE = 108`. Prebuilt `.gbl` binaries also link Silicon Labs Simplicity SDK / RAIL under the Silicon Labs MSLA — see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).

> [!TIP]
> **Recommended: Onboard Zigbee 3.0 NCP (`v0.1.0`)**
> Flash `open_multipan_zbt2.gbl` (`170,568 B`) to the EFR32MG24 and `zbt2_multipan_bridge_ncp_merged.bin` (`766,512 B` NCP app, 8 MB dual-OTA + automatic rollback) to the ESP32-S3. Point stock **OTBR** to `...-if00` and stock **Home Assistant ZHA (`radio_type: znp`)** or **Zigbee2MQTT (`adapter: zstack`)** to `...-if02`. See **[docs/QUICKSTART_HOME_ASSISTANT.md](docs/QUICKSTART_HOME_ASSISTANT.md)** for the 5-minute flash & setup guide.

---

## Hardware & Software Compatibility Matrix

| Component | Supported Version / Mode | Port / Interface | Notes |
| :--- | :--- | :--- | :--- |
| **Connect ZBT-2** | EFR32MG24 + ESP32-S3 (`v0.1.0` / `5a1bfd1`) | Dual USB CDC-ACM (`303a:831a`) | Primary hardware target; Gecko Bootloader untouched (`< 60 s` stock revert) |
| **Home Assistant OS / Core** | Stock HAOS / HA Core (no custom add-ons) | Native USB discovery + manual `if02` | Zero `cpcd` / `zigbeed` host daemons; optional udev rules in `udev/` |
| **Stock OTBR** | `3.x` (`3.5.0+` verified) | `...-if00` (`IID 0`, `460800` bps) | Dynamic home channel (`11..=26`) + bounded micro-hopping `ot-ctl scan` |
| **Home Assistant ZHA** | `radio_type: znp` (`zigpy-znp`, recommended) | `...-if02` (onboard `zigbee-ncp`) | Dual-client Z-Stack 3.30 ZNP (`zigbee-host v0.2.4` / `84e9ec4`); zero-re-pair Z2M → ZHA via `reuse_settings` |
| **Zigbee2MQTT** | `adapter: zstack` (recommended) or `adapter: zoh` | `...-if02` (onboard NCP or Spinel `IID 1`) | `zstack` uses onboard `zigbee-ncp` (NVS at `0x9000`); `zoh` uses Spinel passthrough (`zigbee-herdsman 11.3.0+`) |

---

## At a Glance: What Works, Requirements & When NOT to Use

| Category | Details |
| :--- | :--- |
| **What Works Today** | Simultaneous stock Home Assistant **OTBR** (`if00` / `IID 0`) + stock **Zigbee2MQTT (`adapter: zstack`)** OR stock **Home Assistant ZHA (`zigpy-znp`, `radio_type: znp`)** on `if02` via onboard ESP32-S3 **`zigbee-ncp`** (or **`adapter: zoh`** Spinel passthrough) on a single **Connect ZBT-2** over a shared IEEE 802.15.4 channel (dynamic home channel `11..=26`, plus **bounded opportunistic micro-hopping** for off-channel OTBR `ot-ctl scan` and Zigbee `touchlink/scan`), with zero `cpcd`/`zigbeed` host daemons, per-IID crash isolation, and an unbrickable `< 60 s` revert path to stock firmware. |
| **Requirements** | Home Assistant Connect **ZBT-2** (EFR32MG24 + ESP32-S3), Home Assistant OTBR `3.5.0+`, **Home Assistant ZHA (`radio_type: znp`)** or **Zigbee2MQTT `2.14.4+`** (`adapter: zstack` with onboard ESP32-S3 `zigbee-ncp`, or `adapter: zoh` with `zigbee-herdsman 11.3.0+`), and **both Thread and Zigbee sharing the same steady-state 802.15.4 home channel**. |
| **Known Limitations (When NOT to Use)** | • **Same-channel steady-state operation:** Steady-state Thread and Zigbee PANs share one dynamic home channel (`11..=26`, set by whichever PAN activates first); off-channel `ot-ctl scan` and Zigbee Touchlink probes work via **bounded opportunistic micro-hopping** (`12 ms` listen / `20 ms` hard ceiling / `150 ms` cooldown, CSL-preemptible), but continuous cross-channel operation (e.g., Apple HomePod Ch 25 + Zigbee Ch 15) requires two physical radios.<br>• **Shared 250 kbps airtime, packet rate & broadcast chatter (not raw node count):** Practical single-PHY capacity is bounded by **airtime / packet rate & broadcast chatter** (IEEE 802.15.4 CSMA-CA knee at ~20–25% channel utilization) and **2.4 GHz Wi-Fi overlap**, not a flat 35–40 device wall. Quiet sleepy sensors and bulbs barely consume airtime, whereas chatty 1 Hz power-metering plugs or offline-node broadcast storms matter far more. On a clean channel (Ch 15/20/25) with `StormShaper`, expect **~150–200 aggregate Thread + Zigbee devices** comfortably (`~200` confident ceiling for typical smart-home fleets) when steady-state traffic stays well-behaved (`< 10–15 pkt/s` combined, `< 5%` CCA fail; **76 aggregate devices** — 42 Thread + 34 Zigbee — verified live on ZBT-2 at just `0.16%` CCA fail and `99.92%` Thread unicast MAC ACK despite chatty power plugs + offline-node broadcast retries, leaving wide headroom; **400+ devices** verified in clean-channel `virtual-rf-sim`; firmware tables are sized to **256** — `zigbee-host` `MAX_DEVICES = 256` / `MAX_NEIGHBORS = 256` / `MAX_SOURCE_ROUTE_DESTS = 256` and MG24 `SourceMatchTable<256>` direct sleepy children — so table capacity is not the bottleneck at 200 devices). Split onto two physical radios on orthogonal channels for sustained `>= 5%` CCA fail, Wi-Fi Ch 1/6/11 overlap, heavy broadcast storms / dense high-rate telemetry, or mission-critical locks/heating.<br>• **Hardware scope:** Prebuilt firmware targets **Connect ZBT-2 only** today (not ZBT-1/SkyConnect, Sonoff, or SLZB-06).<br>• **Zigbee mode choice:** Onboard ESP32-S3 `zigbee-ncp` (`adapter: zstack` / ZHA `radio_type: znp`) works natively in stock HAOS; `adapter: zoh` (`zigbee-on-host`) is newer than `ember`/`zstack` and requires `configuration.yaml` setup. Keep network backups either way. |

---

## Live Hardware Proof (Connect ZBT-2, `v0.1.0` / `5a1bfd1`)

Measured on real Connect ZBT-2 silicon (`open_multipan_zbt2.gbl` `170,568 B` + ESP32-S3 `zbt2_multipan_bridge_ncp.bin` `766,512 B` with 8 MB dual-OTA + automatic rollback, `zigbee-host v0.2.4` / `84e9ec4`, **`460,800 bps` `FLOW_CTRL_NONE`**) running stock HA **OTBR 3.5.0** (`if00`) + **Matter Server 9.3.0** + **Home Assistant ZHA (`radio_type: znp`)** and **Zigbee2MQTT 2.14.4** (`if02`, onboard `zigbee-ncp` `adapter: zstack` and `adapter: zoh` verified) concurrently on dynamic home Channel 15:

| Metric | Live Measured Result |
| :--- | :--- |
| **Firmware Identity (`NCP_VERSION`)** | `OPENTHREAD/0.1.0-open-multipan; EFR32MG24; 2026-12-07-microhop` (`v0.1.0` / `5a1bfd1`) |
| **Live Multi-Day Production Soak (HA ZHA + OTBR)** | **`99.89%–99.92%` Thread MAC ACK**, **`0` Spinel/RCP timeouts**, **`0` FCS errors**, **`62 ms`** post-restart Zigbee unicast |
| **Live Off-Channel `ot-ctl scan` (Ch 11–26)** | **`4.92 s`** full 16-channel sweep discovering Ch 25 Apple Thread mesh with **`0` crashes** via bounded micro-hopping |
| **Live Off-Channel Zigbee `touchlink/scan` (16 ch)** | **`11.1 s`** full 16-channel Touchlink sweep with **`0` OTBR crashes** and instant Ch 15 home recovery (**`160 ms`**) |
| **Live Multi-Bulb Group Actuation** | `Living room` Group 4 rapid slider completed in **`696 ms`** (Two-Gear 9 s BTT `StormShaper`) |
| **Thread Mesh Health** | **16/16 peer routers** (`LQ In = 3`), **130+ Matter-over-Thread entities** live |
| **Steady-State Unicast ACK & RF Integrity** | **100%** (8/8 Matter `ping_node`, 6/6 over-the-air `read_attribute` incl. SED, Aqara W500 write+readback), **0 `RxErrFcs`** / **0 `RxErrSec`** |
| **Live Production Scale (`2026-12-13`, OTBR + Z2M/ZHA)** | **76 aggregate devices** (42 Thread + 34 Zigbee) on shared Ch 15 @ 6 dBm: **`0.16%` CCA fail**, **`99.92%` Thread unicast MAC ACK**, **`0` Zigbee `APS_NO_ACK` (`0xB7`)**, **`0` RCP resets** — even with `~15 MAC pkt/s` Thread load (~75% broadcast from offline-node retries + 2 chatty power plugs) |
| **MG24 Crash → Dual-IID Recovery** | **`< 50 ms`** proactive dual-IID `LAST_STATUS(RESET_*)` (vs. `10–30 s` host timeout) |
| **Verified Test Suite (`v0.1.0`)** | **`815/815`** Rust workspace tests + **`10/10`** RAIL Rust tests + **`35/35`** C99 RAIL tests, **`0` clippy warnings** |
| **Revert to Official Stock Firmware** | **`< 60 s`** via intact Gecko Bootloader + `150 → 300 → 1200` escape hatch (no soldering or case opening) |

---

## Supported vs. Unsupported

| Scenario / Configuration | Status | Notes |
| :--- | :---: | :--- |
| **Connect ZBT-2** (EFR32MG24 + ESP32-S3) | **Supported** | Primary hardware target; Gecko Bootloader untouched |
| **Same-channel** Thread + Zigbee (dynamic home channel `11..=26`) | **Supported** | First active PAN sets dynamic home channel; `PHY_CHAN_PREFERRED` advertises `[self.channel]` while sibling is active |
| **Off-channel OTBR `ot-ctl scan` & Zigbee `touchlink/scan`** | **Supported** | Bounded opportunistic micro-hopping (`12 ms` post-TX listen, `20 ms` hard ceiling, `150 ms` cooldown, CSL/`thread_high` preemption, immediate snap-back) |
| **Stock HA OTBR** (`if00`) + **Zigbee2MQTT `adapter: zstack`** (onboard ESP32-S3 `zigbee-ncp`, `if02`) | **Supported** | Native HAOS Z2M add-on UI support; NVS preserved at `0x9000` (flash app updates to `0x30000`) |
| **Stock HA OTBR** (`if00`) + **Home Assistant ZHA `radio_type: znp`** (onboard ESP32-S3 `zigbee-ncp`, `if02`) | **Supported** | First-class dual-client Z-Stack 3.30 ZNP (`zigpy-znp`, `zigbee-host v0.2.4` / `84e9ec4`); zero-re-pair Z2M → ZHA migration via **Keep radio network settings** (`reuse_settings`), manually select `...-if02` |
| **Stock HA OTBR** (`if00`) + **Zigbee2MQTT `adapter: zoh`** (Spinel passthrough, `if02`) | **Supported** | Configure `adapter: zoh` in `configuration.yaml` (see Quickstart) |
| **ZHA (`zigpy-ziggurat`)** Spinel passthrough on `if02` | **Experimental** | Verified in Docker E2E; use **ZHA (`radio_type: znp`)** on onboard `zigbee-ncp` for production ZHA |
| **Steady-state cross-channel** MultiPAN (e.g., Apple HomePod Ch 25 + Zigbee Ch 15) | **Unsupported** | Blocked by single-synthesizer physics (micro-hopping is for brief scans/Touchlink only); use two physical radios |
| **Sustained `>= 5%` CCA fail / heavy broadcast storms / Wi-Fi Ch 1/6/11 overlap** or mission-critical locks/heating | **Use Dual Radios** | Shared 250 kbps CSMA-CA airtime, single-PHY half-duplex TX deafness, & Wi-Fi interference bound real-world multi-hop networks; use dedicated dual-radio hardware (e.g., ZBT-2 + PoE SLZB-06) |
| **Connect ZBT-1 / SkyConnect / Sonoff / SLZB-06** | **Unsupported** | Different MCU/USB bridge hardware; no prebuilt binaries |
| **Direct Philips Hue Green Power (ZGP)** at coordinator | **Use GPPB Router** | `zigbee-host`/`zigbee-ncp` includes GP support, but `< 20 ms` energy-harvested `RxOffset` is most reliable via a nearby GPPB mains router or Hue Bridge |

---

## Track A: Home Assistant Users (5-Min Flash & Setup)

Ready to try Open-MultiPAN on a Connect ZBT-2? Follow the step-by-step guides:

1. **[docs/QUICKSTART_HOME_ASSISTANT.md](docs/QUICKSTART_HOME_ASSISTANT.md)** — 2-minute Thread + Zigbee backup, two-phase flash order (MG24 `.gbl` → ESP32-S3 merged `.bin`), OTBR `if00` + Zigbee2MQTT (`adapter: zstack` / `zoh`) or Home Assistant ZHA (`radio_type: znp`) setup on `if02`, zero-re-pair Z2M → ZHA migration, and 5-minute verification checklist.
2. **[docs/REVERT_TO_STOCK.md](docs/REVERT_TO_STOCK.md)** — Unbrickable `150 → 300 → 1200` recovery guarantee, links to official Nabu Casa stock firmware releases, and exact 3-step revert commands (`< 60 s`).
3. **[docs/ZBT2_MIGRATION_AND_BSP_GUIDE.md](docs/ZBT2_MIGRATION_AND_BSP_GUIDE.md)** — Production udev rules, 48-hour canary gates, and the 12 audited RF/operational safety boundaries.

---

## The Story: Physics vs. Software

It started with a closed apartment door and a stubborn desk lamp: saying *"Hey Siri, turn off all the lights"* fired 26 parallel commands in 280 ms, saturating a separate Zigbee bridge and leaving one lamp silently stuck on. Looking at an existing **Connect ZBT-2** (EFR32MG24 + ESP32-S3) sitting next to that bridge raised a sharper engineering question: *what actually broke in legacy MultiPAN?*

- **Cross-channel MultiPAN is constrained by physics.** A single half-duplex 2.4 GHz transceiver cannot listen to Channel 15 and Channel 25 simultaneously. Fast channel-hopping causes missed incoming frames, blown Thread 192 µs Enhanced-ACK turnarounds, and corrupted Sleepy End Device (SED) polls.
- **Same-channel MultiPAN struggled primarily because of legacy host/firmware architecture.** Nabu Casa made a completely rational product decision to deprecate legacy `cpcd` + `zigbeed` MultiPAN for mainstream Home Assistant users, where support burden from cross-channel expectations, `cpcd` daemon crashes, and small 16–32 entry hardware source-match tables caused unreliable experiences.

Open-MultiPAN explores a narrower, explicitly bounded design space: **same-channel steady-state with bounded opportunistic micro-hopping for scans/Touchlink**, **zero host-side `cpcd`/`zigbeed`**, **hardware-split dual USB CDC-ACM on the ESP32-S3** (optionally hosting our onboard Rust **`zigbee-ncp`** speaking Z-Stack 3.30 ZNP to both stock Z2M `adapter: zstack` and stock Home Assistant ZHA `radio_type: znp`), and a **clean-room `#![no_std]` Rust Multi-PAN RCP** (`ieee802154-core`, `esp32s3-bridge`, `multipan-rcp`) backed by audited `#![no_std]` RustCrypto primitives (`aes`, `zeroize`, `subtle`). Stock `otbr-agent` binds to CDC 0 (`IID 0`) and stock Zigbee2MQTT (`adapter: zstack` via onboard `zigbee-ncp`, or `adapter: zoh` Spinel passthrough) or stock Home Assistant ZHA (`radio_type: znp` via onboard `zigbee-ncp`) binds to CDC 1 (`IID 1`).

---

## How Open-MultiPAN Differs from Nabu Casa's Legacy MultiPAN

Nabu Casa made a rational product decision to deprecate the original Silicon Labs MultiPAN add-on for mainstream users — **cross-channel MultiPAN is defeated by single-radio physics, and the old `cpcd` + `zigbeed` daemon stack added a fragile host failure domain.** Open-MultiPAN takes a fundamentally different architecture:

| Dimension | Nabu Casa's Deprecated Legacy MultiPAN (`cpcd`) | Open-MultiPAN (Same-Channel Dual-CDC) |
| :--- | :--- | :--- |
| **Where Multiplexing Happens** | Host userspace daemon chain (**`cpcd` + `zigbeed` + Silicon Labs MultiPAN add-on**) sharing one serial pipe | **Hardware-split on ZBT-2's ESP32-S3** into two independent USB CDC-ACM ports (`if00` Thread / `if02` Zigbee) — **zero custom HA add-ons** |
| **Host Stacks Required** | Custom MultiPAN add-on + `zigbeed` EZSP emulation | **100% stock HA OTBR** (`if00`) + **100% stock Zigbee2MQTT** (`adapter: zstack` / `zoh`) OR **100% stock Home Assistant ZHA** (`radio_type: znp` via onboard ESP32-S3 `zigbee-ncp`) on `if02` |
| **Channel Policy** | Attempted continuous cross-channel switching (dropped frames, blown 192 µs Enh-Acks, broken SED polls) | **Dynamic home channel (`11..=26`) + bounded opportunistic micro-hopping** (`12 ms` listen / `20 ms` ceiling / `150 ms` cooldown, CSL-preemptible) — zero steady-state retuning, while OTBR `ot-ctl scan` & Zigbee `touchlink/scan` work natively |
| **Crash & Restart Isolation** | A `cpcd` or `zigbeed` hang takes down both Thread and Zigbee | Per-IID `SoftResetIid` + 250 ms DTR debounce: restarting Z2M never drops a single Thread packet; MG24 crash recovers both IIDs in **`< 50 ms`** |
| **Radio Firmware & Source Match** | ~275+ KiB C++ RCP + NVM3 flash stalls + heap + 16–32 entry HW source-match table | **`170,568 B` (`~167 KiB`) `#![no_std]` Rust RCP `.gbl`** (zero heap, zero NVM3) + hardware `RADIOAES` DMA + 2-stage `BCMATCH` + 256-slot O(1) Robin Hood `SourceMatchTable` |
| **RF Coexistence, Fairness & Regulatory** | Unbounded host TX contention | Standard Mode 1 RSSI LBT/CCA (`-75 dBm`), `STORE_CRC`-only RX, `2:1` Thread/Zigbee arbiter with CSL priority, per-IID TX power & region-aware ceiling (`<= 6 dBm` EU/default, `<= 8 dBm` US, `<= 0 dBm` Ch 26) |
| **Whole-Home Burst Protection** | None (Siri/Apple Home unicast storms saturate the shared radio) | On-chip Rust **`StormShaper`** in `zigbee-host` (Two-Gear 9 s BTT governor + unicast/groupcast coalescer; optional standalone **[z2m-storm-shaper](https://github.com/gregoreesmaa/z2m-storm-shaper)** JS extension for external adapters) |

### Why `StormShaper` Is Needed (Real-World *"Hey Siri, turn off all the lights"* Proof)

Voice assistants (Siri / Apple Home) and Home Assistant scenes don't know about Zigbee hardware groups — when you say *"Hey Siri, turn off all the lights"*, Apple Home blasts **20+ separate individual bulb commands at the exact same millisecond**. On a shared 250 kbps 802.15.4 radio, 20 back-to-back unicasts + APS ACKs + retries create a multi-second airtime storm that can starve Thread and leave straggler bulbs stuck on.

**`StormShaper` works on top of your Zigbee2MQTT room groups to turn that storm into a whisper:**
1. **Coalesces bursts into single-packet groupcasts:** In live testing (`2026-12-05 21:54:09–21:54:11`), saying *"Hey Siri, turn off all the lights"* fired ~20 individual `OFF` commands. `StormShaper` intercepted the grouped rooms and collapsed **13 individual commands into 4 single-packet Zigbee groupcasts** (`Living room`, `Kitchen LEDs`, `Kitchen ceiling`, `Dining table`) in ~1 second.
2. **Automatically heals missed bulbs:** Because Zigbee groupcasts aren't individually ACKed, one kitchen ceiling bulb (`0x00124b0001020304`) missed the groupcast. `StormShaper`'s 350 ms verification sweep caught it automatically and fired **1 targeted corrective unicast** (`StormShaper: healed "0x00124b0001020304" -> OFF after 1 corrective unicast(s)`) — every reachable light was off within 2 seconds with zero Thread impact.

---

## Architecture at a Glance

```mermaid
flowchart TB
    subgraph Host["Host (Linux / Pi 5 / HAOS — Stock Daemons)"]
        OTBR["Stock otbr-agent (IID 0)"]
        Z2M["Stock Zigbee2MQTT (adapter: zstack)<br/>or Home Assistant ZHA (radio_type: znp)<br/>via onboard NCP — or adapter: zoh (Spinel)"]
    end

    subgraph Bridge["ESP32-S3 USB Bridge (ESP-IDF v5.4.1 / 766,512 B NCP, 8 MB dual-OTA + rollback)"]
        CDC["Dual USB CDC-ACM + HDLC-Lite + SoftResetIid<br/>Optional onboard zigbee-ncp (-DZBT2_ZIGBEE_NCP=1, ZNP + NVS @ 0x9000)"]
    end

    subgraph Radio["EFR32MG24 802.15.4 RCP MCU (no_std, zero alloc, 170,568 B .gbl)"]
        RCP["multipan-rcp: Dynamic Home Channel + Bounded Micro-Hopping<br/>BCMATCH Enh-Ack + O(1) SourceMatchTable + CSL TxArbiter"]
        CORE["ieee802154-core: 802.15.4-2015 MAC + RustCrypto AES-128-CCM* + CRC + Multi-IID Spinel"]
    end

    subgraph Sim["Offline Verification & Policy Library (std)"]
        ZH["zigbee-host + zigbee-znp + zigbee-ncp: Zigbee 3.0 Stack + ZNP + Two-Gear StormShaper"]
        VRF["virtual-rf-sim: Half-Duplex Medium + 35 COTS Devices + otbr_stdio_bridge + DLT 195 PCAP"]
    end

    OTBR -->|"Virtual CDC 0 (Spinel IID 0, if00)"| CDC
    Z2M -->|"Virtual CDC 1 (ZNP or Spinel IID 1, if02)"| CDC
    CDC <-->|"Single HDLC-Lite Link (460,800 bps, FLOW_CTRL_NONE)"| RCP
    RCP --- CORE
    ZH --- CORE
    RCP <-->|"RadioHal Trait"| VRF
```

### Workspace Crates & External `zigbee-host v0.2.4` (`84e9ec4`) Dependencies

`ieee802154-core`, `zigbee-host`, and the ESP32-S3 onboard `libzigbee_ncp.a` + `zigbee_ncp_ffi.h` artifact are consumed directly from [`gregoreesmaa/zigbee-host`](https://github.com/gregoreesmaa/zigbee-host) (`v0.2.4` / `84e9ec4`, via Cargo git revision and `scripts/fetch_zigbee_ncp.sh`) rather than vendored in this repository.

| Crate | Source / Target | What It Does | Failure Mode Addressed |
| :--- | :---: | :--- | :--- |
| **`esp32s3-bridge`** | workspace (`no_std`) | Dual virtual USB CDC-ACM multiplexer (`HostPort::Thread` = IID 0, `HostPort::Zigbee` = IID 1) over lock-free SPSC rings with slice-by-4 PPP FCS-16, true dual-core `DualCdcBridge::split()` (`UsbCoreHalf` + `RadioCoreHalf`, `Send`, `!Sync`, zero mutexes), and USB OUT NAK backpressure (`should_nak_usb_out`) | Host-side `cpcd` single-point-of-failure; DTR/RTS drop injects `SoftResetIid` so a Zigbee crash never drops a single Thread frame |
| **`multipan-rcp`** | workspace (`no_std`) | Promiscuous Multi-PAN RCP with dynamic non-hardcoded home channel (`11..=26`), **bounded opportunistic micro-hopping** (`12 ms` post-TX listen, `20 ms` hard ceiling, `150 ms` cooldown, CSL/`thread_high` preemption, immediate snap-back), OTBR 3.5.0 Spinel compatibility (3-byte `[status, 0, 0]` `LastStatus` on sync `STREAM_RAW` rejections, non-fatal `PhyChan` replies), mid-frame `BCMATCH` pre-EOF Imm-Ack / encrypted Thread 2015 Enh-Ack + CSL IE, 256-slot Robin Hood `SourceMatchTable`, atomic `RadioHal::transmit_with_cca`, internal CSMA-CA backoff (`xorshift32`), and CSL-aware `TxArbiter` | Missed 192 µs Enh-Ack deadlines, software CCA-then-TX TOCTOU races, OTBR scan/Touchlink crashes, hardware source-match table exhaustion, and local Zigbee TX trampling Thread CSL windows |
| **`virtual-rf-sim`** | workspace (`std`) | **Deterministic protocol & scheduling verification harness** (not a substitute for real 2.4 GHz RF/Wi-Fi hardware testing): microsecond half-duplex airtime model, per-receiver spatial-reuse collision detection, CSMA-CA backoff, 35 simulated COTS devices, `otbr_stdio_bridge` (`--zigbee-chaos` and `--zigbee-tcp` for live `otbr-agent` + `zigbee-herdsman` Docker bake-offs), Wireshark `DLT 195` `.pcap` export, and release micro-benchmarks | Shipping unverified protocol, timing-budget, and scheduling logic before real silicon testing |
| **`ieee802154-core`** | `zigbee-host v0.2.4` (`84e9ec4`, `no_std`) | IEEE 802.15.4-2015 MAC parser/builder (including Enh-Ack `seq_num_suppression`, `dst_pan_id` compression, and `SecurityLevel` mirroring), constant-time AES-128-CCM\* backed by RustCrypto `aes` (`Aes128Enc`) + `zeroize` + `subtle` (`#![no_std]`), slice-by-8 CRC-16-CCITT, Multi-IID Spinel (`PROP_STREAM_RAW` RX/TX metadata codec) & HDLC-Lite | Closed vendor MAC stacks and timing-leaky software crypto |
| **`zigbee-host`** + **`libzigbee_ncp.a`** | `zigbee-host v0.2.4` (`84e9ec4`, `std` / ESP-IDF) | Clean-room Zigbee 3.0 stack (`zigbee-host`), dual-client TI Z-Stack 3.30 ZNP wire codec (`zigbee-znp`, supporting both Zigbee2MQTT `adapter: zstack` and Home Assistant ZHA `zigpy-znp` / `radio_type: znp`), and prebuilt ESP32-S3 onboard NCP staticlib + `zigbee_ncp_ffi.h` (`scripts/fetch_zigbee_ncp.sh`) with Two-Gear 9 s BTT `StormShaper`, Touchlink per-frame channel metadata, Green Power, direct SED restore/hardening, cold-boot/failover `MTORR`, and NVS persistence at `0x9000` | 20-bulb Siri unicast storms (collapsed into 1 APS Groupcast), chatty default responses (~40% airtime cut), cold-boot routing blackholes, and first-class Z2M (`adapter: zstack`) & Home Assistant ZHA (`radio_type: znp`) support |

---

## Track B: Developers & Virtual-RF Benchmarks

Minimal `#![no_std]` RustCrypto dependencies (`aes`, `zeroize`, `subtle`) with zero heap allocation on the firmware crates:

```bash
# 1. Run all workspace unit, crypto, protocol, commissioning, and end-to-end RF tests
cargo test --workspace

# 2. Verify strict no_std compilation of the embedded workspace crates
cargo check -p esp32s3-bridge -p multipan-rcp --no-default-features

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

### Capacity, Hard Firmware Limits & Empirical Scaling (`tests/scaling_limits.rs`)

Because `open-multipan` runs Thread (`otbr-agent`) in Linux RAM and Zigbee (`zigbee-ncp` on ESP32-S3 or `adapter: zoh` on host) with zero legacy 32-entry NCP table caps, **device capacity is governed by airtime, packet rate & broadcast chatter — not raw node count alone.** Quiet sleepy sensors and bulbs barely consume airtime, whereas chatty 1 Hz power-metering plugs or offline-node broadcast retry storms consume orders of magnitude more channel budget. Capacity is bounded by three concrete limits rather than an arbitrary 35–40 device cutoff:

1. **Hard Firmware & Protocol Table Limits:**
   - **`SourceMatchTable<256>` (`multipan-rcp`):** **256** direct sleepy-child indirect-TX slots in SRAM (`12 B/slot` = 3 KiB, shared across Thread + Zigbee; 257th returns `SrcMatchError::TableFull` / `SPINEL_STATUS_NOMEM`). With `MAX_END_DEVICE_CHILDREN = 0`, Zigbee SEDs attach to mains routers (**0** coordinator slots used), leaving all **256** slots for direct Thread SEDs (Thread SEDs behind peer routers consume 0 BR slots).
   - **`TxArbiter` & `DualCdcBridge`:** 16-frame bounded TX queue per IID, 8 concurrent CSL windows, `2:1` Thread/Zigbee anti-starvation, and 4 KiB SPSC USB CDC rings with USB OUT NAK backpressure.
   - **Protocol Spec:** Thread 1.3/1.4 caps active Thread Routers at **32 per partition** regardless of MultiPAN; `zoh` host-side Zigbee tables live in host RAM.

2. **Empirical `virtual-rf-sim` Scaling Sweep (Channel 15, 250 kbps, 10 s autonomous traffic + CSL + concurrent Siri 20-bulb / 10-Thread burst):**

| Workload / RF Profile | Verified Passing Range | Measured Breaking Point & Failure Mode |
| :--- | :--- | :--- |
| **Clean Ch 15 — Normal Smart-Home Chatter** *(0% Wi-Fi; 15 s ZB Link Status, 16 s Thread MLE, 20–30 s reports, 5 s Thread SED polls)* | **40 → 400+ devices** (`0.9% → 7.5%` airtime, `0` collisions, `0` dropped Enh-Acks; stays within SLOs even at `1,000` devices / `18.0%` airtime) | Normal smart-home chatter is only `~0.13 fps/device` (`< 1%` airtime at 40 devices); clean 1-hop airtime does not saturate until `> 1,000` normal devices. |
| **Clean Ch 15 — 6× High-Chatter** *(0% Wi-Fi; ~3 s power-plug reports, ~0.8 s SED polls)* | **40 → 200 devices** (`3.6% → 17.6%` airtime, `< 2%` CCA drops, `100%` burst delivery) | **Fails at 300 devices** (`26.0%` airtime, `~192 fps`, `2.14%` CSMA-CA CCA drops, `2.70%` RF collisions) — empirically pinpointing the IEEE 802.15.4 CSMA-CA saturation knee at **~20–25% channel utilization (`~150–200 fps`)**. |
| **Congested Ch 15 — 25% Uncoordinated 2.4 GHz Wi-Fi** *(normal chatter + uncoordinated 4 ms Wi-Fi bursts)* | **Unreliable even at 40 devices** | **Fails at 40 devices** (`1.0%` 802.15.4 airtime): uncoordinated Wi-Fi bursts collide mid-frame with unacknowledged Groupcasts (`10/20` ZB) and Thread unicasts (`8–9/10` TH). |

3. **Real-World 2.4 GHz Hardware Boundary & Live Production Datapoint (`2026-12-13`):**
   - **Verified live ZBT-2 production telemetry (`2026-12-13`):** **76 aggregate devices** (**42 Thread + 34 Zigbee** via OTBR + onboard ESP32-S3 `zigbee-ncp` / Z2M) on shared Channel 15 at `6 dBm` running cleanly at **`0.16%` CCA failure**, **`99.92%` Thread unicast MAC ACK**, **`0` Zigbee `APS_NO_ACK` (`0xB7`)**, and **`0` RCP resets** — even while carrying `~15 MAC pkt/s` on Thread (~75% broadcast chatter from offline-node retries + 2 chatty power-metering plugs).
   - **Practical multi-hop operating envelope:** `virtual-rf-sim` models exact 250 kbps airtime, half-duplex TX-blinds-RX, and CSMA-CA on a clean 1-hop channel — it does **not** model real-world 2–3× multi-hop relay airtime amplification, hidden nodes, multipath fading, or neighbor Wi-Fi sidelobes. In real homes on a clean channel (Ch 15/20/25, avoiding Wi-Fi Ch 1/6/11 overlap) with `StormShaper`, expect **~150–200 aggregate Thread + Zigbee devices** comfortably (`~200` confident ceiling for typical smart-home fleets) when steady-state traffic stays well-behaved (`< 10–15 pkt/s` combined, `< 5%` CCA failure) — firmware tables (`zigbee-host` `MAX_DEVICES = 256`, `MAX_NEIGHBORS = 256`, `MAX_SOURCE_ROUTE_DESTS = 256`; MG24 `SourceMatchTable<256>` direct sleepy children) are not the bottleneck at 200 devices, and the live 76-device ZBT-2 deployment sits at only `0.16%` CCA fail (over 30× below the `5%` split threshold) even with chatty plugs and offline-node broadcast chatter, leaving substantial headroom when most nodes are quiet sleepy sensors/bulbs.
   - **Genuine single-PHY caveats & when to split onto dual radios:** Single-PHY half-duplex RX deafness during local TX, autonomous router CSMA-CA contention (outside the coordinator's `TxArbiter`), and 2.4 GHz Wi-Fi overlap remain physical realities. Migrate to dual orthogonal radios (e.g., ZBT-2 + PoE SLZB-06) whenever **sustained CCA failures reach `>= 5%`**, **high broadcast storms or dense high-rate telemetry** saturate the channel, **FPB indirect drops** occur, or **p99 actuation latency exceeds `250 ms`**.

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
- **Live Connect ZBT-2 silicon operation & multi-day production soak (`v0.1.0` / `5a1bfd1`):** EFR32MG24 `open_multipan_zbt2.gbl` (`170,568 B`) + ESP32-S3 `zbt2_multipan_bridge_ncp.bin` (`766,512 B` with 8 MB dual-OTA + automatic rollback, `zigbee-host v0.2.4` / `84e9ec4`, **`460,800 bps` `FLOW_CTRL_NONE`**), running stock HA OTBR `3.5.0` + Matter `9.3.0` alongside Home Assistant ZHA (`radio_type: znp`) and Zigbee2MQTT (`adapter: zstack` / `zoh`). Live multi-day ZBT-2 production soak with Home Assistant ZHA + OTBR verified **`99.89%–99.92%` Thread MAC ACK**, **`0` Spinel/RCP timeouts**, **`0` FCS errors**, and **`62 ms` post-restart Zigbee unicast**, plus live 16-channel `ot-ctl scan` (`4.92 s`, Ch 25 Apple Thread mesh discovered, `0` crashes), live 16-channel `touchlink/scan` (`11.1 s`, `0` OTBR crashes, `160 ms` Ch 15 recovery), and live `Living room` Group 4 rapid slider (`696 ms`).
- **Strict `#![no_std]`, warning-free 3-crate workspace (+ external `zigbee-host` crates):** `815/815` Rust workspace tests + `10/10` RAIL Rust tests + `35/35` C99 RAIL tests pass with `0` clippy warnings (`clippy --all-targets -- -D warnings` and `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`), and the embedded firmware crates (`esp32s3-bridge`, `multipan-rcp`, plus `ieee802154-core` from `zigbee-host`) pass strict `--no-default-features` checks.
- **Live stock host interoperability harnesses (`docker/`):** `otbr_stdio_bridge` wires real upstream `otbr-agent` into `DualCdcBridge` + `MultipanRcp` + `VirtualRfMedium`, with `--zigbee-chaos` and `--zigbee-tcp` bake-offs against stock `zigbee-herdsman` (`adapter: zoh`) and `zigpy-ziggurat` (ZHA).
- **Audited constant-time crypto, timing & protocol verification:** AES-128-CCM\* backed by `#![no_std]` RustCrypto `aes` + `zeroize` + `subtle`, `BCMATCH` Enh-Ack + CSL IE generation well inside the 192 µs turnaround budget, `SourceMatchTable` IID isolation, and 12 end-to-end scenarios in `virtual-rf-sim`.

### Explicit Limitations & Architectural Boundaries
- **`virtual-rf-sim` is a deterministic protocol & scheduling verification harness:** It validates state machines, crypto, timing budgets, and arbitration logic deterministically, not real-world multipath or Wi-Fi coexistence.
- **Shared-channel `TxArbiter` scope:** Prevents *local coordinator* TX from trampling Thread CSL windows; autonomous Zigbee routers and end devices transmitting independently on the shared channel still rely on standard IEEE 802.15.4 CSMA-CA.
- **StormShaper Groupcast trade-off:** APS Groupcast is **unacknowledged at L3/L4** — it trades per-bulb ACK certainty for burst relief and pairs with a staggered post-burst verification sweep.

### Remaining Hardware & Integration Work (What's Next)
- **Hardware sniffer / oscilloscope 192 µs turnaround sign-off:** Live multi-day ZBT-2 production soak with Home Assistant ZHA + OTBR is already verified (`99.89%–99.92%` Thread MAC ACK, `0` Spinel/RCP timeouts, `0` FCS errors, `62 ms` post-restart Zigbee unicast); optional bench 802.15.4 sniffer / oscilloscope 192 µs turnaround sign-off remains nice-to-have.
- **Optional non-EFR32 `RadioHal` targets:** Port `RadioHal` to additional open-datasheet 802.15.4 MCUs such as **ESP32-H2** or **nRF54L15** devkits.

---

## Further Reading & Contributing

- **[docs/QUICKSTART_HOME_ASSISTANT.md](docs/QUICKSTART_HOME_ASSISTANT.md)** — 5-minute Home Assistant flash, OTBR + ZHA (`znp`) or Z2M (`zstack`/`zoh`) configuration, and verification checklist.
- **[docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md)** — Common flashing, USB port, OTBR/ZHA/Z2M, and RF coexistence diagnostics & fixes.
- **[docs/REVERT_TO_STOCK.md](docs/REVERT_TO_STOCK.md)** — `< 60 s` revert to official Nabu Casa stock ZBT-2 firmware.
- **[CHANGELOG.md](CHANGELOG.md)** — Release history, firmware binary sizes, and upgrade notes.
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
