# Open-MultiPAN Architecture

## How it fits together

Inside the Home Assistant Connect ZBT-2 are two chips working as a team: an ESP32-S3 handling USB and an EFR32MG24 handling the 2.4 GHz radio. The ESP32-S3 presents two separate USB serial ports to your host – one for Thread (OpenThread Border Router) and one for Zigbee (Home Assistant ZHA or Zigbee2MQTT) – so both stock integrations plug straight in without any extra bridge daemon. Behind the scenes, the two chips multiplex both networks onto the single EFR32MG24 radio on a shared channel, letting your Thread and Zigbee devices coexist cleanly on one antenna.

Open-MultiPAN is a clean-room Rust IEEE 802.15.4 Multi-PAN (Thread + Zigbee) firmware architecture and virtual-RF verification harness designed to run **stock `otbr-agent`** (Thread, `IID 0`) and **stock Zigbee2MQTT (`adapter: zstack`) or stock Home Assistant ZHA (`zigpy-znp`, `radio_type: znp`)** via onboard ESP32-S3 `zigbee-ncp` – or `adapter: zoh` Spinel passthrough – (Zigbee, `IID 1`) concurrently on a single 2.4 GHz radio without host-side `cpcd` indirection.

```
  [Stock otbr-agent (IID 0)]    [Stock Zigbee2MQTT (zstack / zoh)
               |                 or Home Assistant ZHA (znp) (IID 1)]
        USB CDC-ACM 0                  USB CDC-ACM 1
               \                              /
        [ESP32-S3 Bridge: DualCdcBridge + optional onboard zigbee-ncp]
        (CachePadded SPSC rings + HDLC-Lite mux + ZNP/NVS @ 0x9000)
                               |
                    Single UART / SPI HDLC-Lite
                               |
             [multipan-rcp: MultipanRcp (no_std)]
        (Dynamic Home Channel + Bounded Micro-Hopping,
         BCMATCH Enh-Ack, SourceMatchTable, TxArbiter)
                               |
                        RadioHal trait
                               |
        [Hardware Radio (EFR32MG24 / ESP32-H2 / nRF54L15)]
          or [virtual-rf-sim (+ zigbee-host offline sim)]
```

---

## 1. Workspace Crates

This repository contains 3 local workspace crates (`esp32s3-bridge`, `multipan-rcp`, `virtual-rf-sim`) and depends on 4 companion crates (`ieee802154-core`, `zigbee-host`, `zigbee-znp`, `zigbee-ncp`) from [`gregoreesmaa/open-znp`](https://github.com/gregoreesmaa/open-znp) (`v1.0.1`).

### 1.1 Local Workspace Crates (`open-multipan`)

| Crate | `no_std` | Role |
|---|---|---|
| `esp32s3-bridge` | Yes (`default = []`) | Hardware-abstracted dual-CDC USB bridge firmware core replacing host `cpcd`. Multiplexes `HostPort::Thread` (`IID 0`) and `HostPort::Zigbee` (`IID 1`) onto a single HDLC-Lite RCP link over lock-free SPSC rings with true dual-core `DualCdcBridge::split()` (`UsbCoreHalf` + `RadioCoreHalf`, `Send`, `!Sync`, zero mutexes), fair scheduling, and USB OUT NAK backpressure (`should_nak_usb_out`). |
| `multipan-rcp` | Yes (`default = []`) | Promiscuous Multi-PAN RCP with **dynamic non-hardcoded home channel (`11..=26`)** and **bounded opportunistic micro-hopping** (`12 ms` post-TX listen, `20 ms` hard ceiling, `150 ms` cooldown, CSL/`thread_high` preemption, immediate snap-back). Implements `RadioSpinel::Init()` handshake (`SPINEL_CAP_802_15_4_2450MHZ_OQPSK=24`, `SPINEL_CAP_CONFIG_RADIO=34`, `SPINEL_CAP_RCP_API_VERSION=64`, `SPINEL_CAP_RCP_MIN_HOST_API_VERSION=65`, `SPINEL_CAP_MAC_RAW=513`, `SPINEL_STATUS_UNIMPLEMENTED`), OTBR 3.5.0 Spinel compatibility (3-byte `[status, 0, 0]` `LastStatus` on sync `STREAM_RAW` TX rejections when `stream_raw_ot_metadata == true`; non-fatal `PropValueIs(PhyChan, &[self.channel])` when `sibling_active || ch == 0`), `PROP_STREAM_RAW` metadata, `poll_tx_with_spinel` / `build_tx_done_spinel` TX-done/ACK/FPB notifications, atomic `RadioHal::transmit_with_cca`, O(1) SRAM `SourceMatchTable`, `BCMATCH` pre-EOF Imm-Ack/Enh-Ack synthesis, CSL-aware `TxArbiter` with internal CSMA-CA exponential backoff (`xorshift32`) and configurable `csma_guard_us`, and stack-isolated per-IID soft reset (`SPINEL_RESET_STACK`). |
| `virtual-rf-sim` | `std` | **Deterministic protocol & scheduling verification harness** (not a substitute for real 2.4 GHz RF/Wi-Fi hardware testing): microsecond-accurate half-duplex RF medium model (`VirtualRfMedium`) with per-receiver spatial-reuse collisions, 35 simulated COTS nodes (20 Zigbee bulbs, 10 Thread nodes, 5 SEDs), stress scenarios (1–12), `otbr_stdio_bridge` (`--zigbee-chaos` and `--zigbee-tcp` for live `otbr-agent` + `zigbee-herdsman` Docker bake-offs), Wireshark PCAP exporter (`LINKTYPE_IEEE802_15_4_WITHFCS = 195`), and `--bench` hot-path micro-benchmarks. |

### 1.2 Companion Crates (`gregoreesmaa/open-znp` `v1.0.1`)

| Crate | `no_std` | Role |
|---|---|---|
| `ieee802154-core` | Yes (`default = ["spinel"]`) | IEEE 802.15.4-2015 MAC frame parser/builder (Imm-Ack, Enh-Ack with `seq_num_suppression`, `dst_pan_id` compression, and `SecurityLevel` mirroring, Header IEs, CSL IE), constant-time AES-128 & CCM* (`L = 2`, all 8 security levels) backed by `#![no_std]` RustCrypto `aes` (`Aes128Enc`) + `zeroize` + `subtle`, slice-by-8 (or `crc-small-table` compact) IEEE 802.15.4 FCS-16 & PPP FCS-16, Multi-IID Spinel (`PROP_STREAM_RAW` RX/TX metadata codec) & HDLC-Lite codec. |
| `zigbee-host` | Yes (`+ alloc`) | Clean-room Zigbee 3.0 stack (`open-znp v1.0.1`) & `StormShaper` policy library speaking Multi-IID Spinel (`IID 1`). Implements Permit-Join timer, BDB §10.1 Install-Code CRC-16 + MMO-128 derivation, TCLK exchange (`Request-Key`/`Transport-Key`/`Verify-Key`/`Confirm-Key`), router-mediated `Update-Device`, NV `incoming_frame_counters` export/restore, Touchlink per-frame channel metadata, Green Power, direct SED restore/hardening, ZDO/ZCL codecs, fallible `try_encode_into` + `Display`/`Error`, ZCL `disable_default_response = true`, NWK/APS AES-128-CCM* security, cold-boot/failover Many-to-One source routing (`MTORR` / `Route Record`), and Two-Gear 9 s BTT `StormShaper`. Runs onboard the ESP32-S3 via `zigbee-ncp` or offline in `virtual-rf-sim`. |
| `zigbee-znp` | Yes (`default = ["green-power"]`) | Dual-client TI Z-Stack 3.30 ZNP (`MT_SYS`, `MT_ZDO`, `MT_AF`, `MT_UTIL`, `MT_SAPI`, `MT_APP_CNF`, `MT_GP`) serial framing and command codec for both stock `zigbee-herdsman` (`adapter: zstack`) and stock Home Assistant ZHA (`zigpy-znp`, `radio_type: znp`). |
| `zigbee-ncp` | Yes (`+ alloc`) | Onboard ESP32-S3 Zigbee 3.0 NCP (`-DZBT2_ZIGBEE_NCP=1` / `CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP=y`, built with `profile-zbt2-esp32s3`, `aes-hw-esp32s3`, and `crc-small-table`) connecting `zigbee-znp` on CDC 1 (`if02`) to `zigbee-host` and Multi-IID Spinel (`IID 1`), backed by ESP-IDF NVS at `0x9000` with 30× NOR flash wear reduction. |

---

## 2. Wire Contracts

### 2.1 Spinel Multi-IID Framing
Every Spinel frame starts with a 1-byte header:

```
Bit:   7   6 | 5   4 | 3   2   1   0
      +------+-------+---------------+
      | 1  0 |  IID  |      TID      |
      +------+-------+---------------+
```

- **FLG (`0b10`)**: `SPINEL_HEADER_FLAG = 0x80`. Frames failing `(byte & 0xC0) != 0x80` are rejected with `SpinelError::InvalidHeader`.
- **IID (2 bits)**: `Thread = 0`, `Zigbee = 1`, `Control = 2`, `Reserved = 3`.
- **TID (4 bits)**: Transaction ID (`0` for unsolicited notifications such as `PROP_STREAM_RAW`).
- **Stack-Isolated Soft Reset**: `SPINEL_CMD_RESET` with `SPINEL_RESET_STACK = 0x02` resets only the issuing IID's PAN config, TX queue entries, and `SourceMatchTable` entries (`clear_iid`), leaving the sibling stack uninterrupted (zero Thread packet loss during a Zigbee host crash/restart).
- **Packed Integers**: Standard Spinel `uint21` (`MAX_UINT21 = 0x001F_FFFF`) for command and property IDs; Spinel protocol version `4.3`.
- **OpenThread `RadioSpinel::Init()`, OTBR 3.5.0 Compatibility & Dynamic Home Channel / Bounded Micro-Hopping**:
  - Implements the `RadioSpinel::Init()` property handshake advertising `SPINEL_CAP_802_15_4_2450MHZ_OQPSK = 24`, `SPINEL_CAP_CONFIG_RADIO = 34`, `SPINEL_CAP_RCP_API_VERSION = 64`, `SPINEL_CAP_RCP_MIN_HOST_API_VERSION = 65`, and `SPINEL_CAP_MAC_RAW = 513`, returns `SPINEL_STATUS_UNIMPLEMENTED` on unknown properties, encodes/decodes `PROP_STREAM_RAW` RX/TX metadata, and emits async TX-done / ACK / FPB confirmations via `poll_tx_with_spinel` / `build_tx_done_spinel`.
  - **OTBR 3.5.0 Wire Compatibility**: Synchronous `PROP_STREAM_RAW` TX rejections emit a 3-byte `[status, 0, 0]` `LastStatus` payload when `stream_raw_ot_metadata == true` (matching `otbr-agent`'s `HandleTransmitDone` parser), and `PhyChan` writes when `sibling_active || ch == 0` return non-fatal `PropValueIs(PhyChan, &[self.channel])` rather than crashing OTBR.
  - **Two-Party Coordinated Channel Consensus (`PhyChan`)**: `MultipanRcp` tracks `requested_channel[2]` (per IID `0`/`1`) and `pending_channel_switch: Option<u8>`. While a sibling IID is active, a unilateral `PhyChan` write records the requester's target channel (`11..=26`) without disrupting the sibling; once **both** IIDs request the same target channel, MG24 switches seamlessly (immediately if idle, or deferred via `pending_channel_switch` until `radio_busy_for_channel_switch` clears). When solo, a single IID switches directly.
  - **Vendor Properties & Bridge Diagnostics (`telemetry.rs`, `cmd_mode_parser.c`, `usb_uart_bridge_main.c`)**:
    - `SPINEL_PROP_VENDOR_MULTIPAN_TELEMETRY` (`0x3F00`, `TELEMETRY_FORMAT_V1`, `96 B`): backward-compatible v1 payload (`4 B` header + `9 × u64` `RcpTelemetry` + `5 × u32` `RailDiagCounters`).
    - `SPINEL_PROP_VENDOR_MULTIPAN_HOME_CHANNEL` (`0x3F01`): `GET` returns `[active_ch, req_iid0, req_iid1, flags]` (`bit 0 = iid0_active`, `bit 1 = iid1_active`, `bit 2 = pending_channel_switch`); `SET &[ch]` forces a coordinated home-channel move (`11..=26`) across both IIDs immediately when idle or via `pending_channel_switch` when busy.
    - `SPINEL_PROP_VENDOR_MULTIPAN_TELEMETRY_V2` (`0x3F02`, `TELEMETRY_FORMAT_V2`, `116 B`): extends v1 with `cca_fail_count` (`u64`), `tx_aborted_count` (`u64`), and the 4-byte `channel_state` tuple `[active_ch, req_iid0, req_iid1, flags]`.
    - ESP32-S3 command mode (`150 → 300 → 1200` on `-if00`) exposes `'s'` (bridge stats including `uart_rx_ovf` and `uart_frame_err`), `'t'` (queries `0x3F02` v2 with automatic `0x3F00` v1 fallback, reporting `fcs_drops`, `cca_fail`, `tx_aborted`, `eusart_rxof`, `rx_fifo_ovf`, `active_ch`, and `req_ch`), and `'c'` (queries `0x3F01` for `active_ch`, `req_thread`, `req_zigbee`, `flags`).
  - **Dynamic Non-Hardcoded Home Channel & Bounded Opportunistic Micro-Hopping**: Whichever PAN activates first establishes the dynamic home channel `self.channel` (`11..=26`). `PHY_CHAN_PREFERRED` advertises `[self.channel]` while a sibling IID is active and full `11..=26` when solo. Off-channel `PROP_STREAM_RAW` probes (such as OTBR `ot-ctl scan` and Zigbee Touchlink) execute bounded micro-hops (`12 ms` post-TX listen, `20 ms` hard ceiling, `150 ms` cooldown, preemptible by Thread CSL / `thread_high` traffic) with immediate snap-back to dynamic `self.channel`.
  - Verified both in Docker (`docker/Dockerfile.otbr-test` + `docker/Dockerfile.zoh-client`) and live on Connect ZBT-2 silicon (historical `v0.1.0` / `5a1bfd1` multi-day soak snapshot, `2026-12-07-microhop`: `open_multipan_zbt2.gbl` `170,568 B`, `zbt2_multipan_bridge_ncp.bin` `766,512 B` with 8 MB dual-OTA + automatic rollback).

### 2.2 HDLC-Lite Transport (RFC 1662 / OpenThread)
Frames on the bridge-to-RCP link use:

```
[0x7E] <escaped Spinel payload> <escaped FCS16-LE> [0x7E]
```

- **Delimiters & Escapes**: `HDLC_FLAG = 0x7E`, `HDLC_ESCAPE = 0x7D`, XOR mask `0x20`. Escaped bytes: `0x7E`, `0x7D`, `0x11` (XON), `0x13` (XOFF), `0xF8` (OpenThread vendor special).
- **Integrity**: PPP FCS-16 (CRC-16/X-25, reflected polynomial `0x8408`, init `0xFFFF`, valid residue `HDLC_FCS_GOOD = 0xF0B8`) accelerated via a compile-time `slice-by-4` LUT in `esp32s3-bridge` (while IEEE 802.15.4 FCS-16 in `ieee802154-core` uses a `slice-by-8` LUT).

### 2.3 IEEE 802.15.4-2015 Enh-Ack & `<192 us` Turnaround Budget
IEEE 802.15.4 mandates `aTurnaroundTime = 12 symbols = 192 us` (`A_TURNAROUND_TIME_US = 192`) between RX EOF and ACK TX start:

| Phase | Budget | Mechanism |
|---|---|---|
| Radio RX -> TX synth ramp-up | `40 us` | Reserved hardware margin (`192 - 152`). |
| CPU ACK synthesis + AES-128-CCM* | `<= 152 us` (`MAX_ACK_GEN_BUDGET_US`) | Pre-computed during mid-frame `BCMATCH` interrupt (`MultipanRcp::on_header_prefix`), before EOF arrives. |

At `BCMATCH` (once the MAC header prefix is clocked in, up to 23 bytes):
1. `parse_header_prefix` extracts FCF, addressing, and security header.
2. `SourceMatchTable` performs an O(1) lookup on `(Iid, pan_id, MatchAddr)` to set the Frame Pending Bit (FPB).
3. For Thread 2015 frames requesting ACK, `build_enh_ack_with_cipher` mirrors the incoming frame's `seq_num_suppression`, `dst_pan_id` compression, and `SecurityLevel`, computes the CSL Phase IE (`csl_phase` relative to `csl_phase_ref_us` and `csl_period` in 160 us units), and runs AES-128-CCM* using the pre-expanded `Aes128` key schedule, storing the complete PSDU + FCS into `PendingAckPlan` and caching the prefix in `PendingHeaderCache`.
4. On EOF (`on_frame_received`), after verifying trailing IEEE 802.15.4 FCS-16, the pre-built ACK is handed directly to `RadioHal::transmit_at(rx_end_us + 192, plan.ack_bytes())` without re-parsing or re-encrypting.

### 2.4 Zigbee 3.0 / PRO NWK / APS & MultiPAN Coexistence
- **Security & Commissioning**: Zigbee NWK and APS frames use AES-128-CCM* (`L = 2`, 13-byte nonce: `src_ieee_le(8) || frame_counter_le(4) || sec_ctrl(1)`), with monotonic frame-counter replay rejection and NV `incoming_frame_counters` export/restore. Supports Zigbee 3.0 Permit-Join timer enforcement, official BDB §10.1 Install-Code CRC-16 + AES-MMO-128 link-key derivation, full Trust Center Link Key (TCLK) exchange (`Request-Key` / `Transport-Key` / `Verify-Key` / `Confirm-Key`), and router-mediated `Update-Device` joining.
- **ZDO / ZCL & Fallible Encoding**: Handles ZDO `Node_Desc_rsp`, `Active_EP_rsp`, and `Match_Desc_rsp`, full ZCL data types, and fallible `try_encode_into` APIs with standard `Display` / `Error` implementations.
- **Zero Sleepy Children on Coordinator**: `MAX_END_DEVICE_CHILDREN = 0` advertises `end_device_capacity = false` in coordinator beacons so sleepy end devices attach to always-on mains routers rather than consuming coordinator source-match/indirect-TX slots.
- **Airtime Reduction**: ZCL commands default to `disable_default_response = true` (~40% Zigbee airtime reduction).
- **Storm Shaper (`storm_shaper/`)**:
  - Two-Gear 9 s BTT sliding-window broadcast governor (<= 7 multi-hop broadcasts per 9 s window).
  - 100 ms multi-bulb Groupcast coalescer with state-aware deduplication. Note: APS Groupcast is unacknowledged at L3/L4 (trading per-device ACK certainty for burst relief on the shared 2.4 GHz channel) and pairs best with a staggered verification sweep for stubborn bulbs.
  - Paced APS unicast queue with bounded retries.
  - **Live Real-World Proof (`2026-12-05 21:54:09–21:54:11`, *"Hey Siri, turn off all the lights"*):** Saying *"Hey Siri, turn off all the lights"* fired ~20 individual `OFF` commands at the same millisecond. `StormShaper` intercepted the grouped rooms and collapsed **13 individual commands into 4 single-packet Zigbee groupcasts** (`Living room`, `Kitchen LEDs`, `Kitchen ceiling`, `Dining table`) in ~1 second. One kitchen ceiling bulb (`0x00124b0001020304`) missed the unacknowledged groupcast; `StormShaper`'s 350 ms verification sweep caught it automatically and fired 1 targeted corrective unicast (`StormShaper: healed "0x00124b0001020304" -> OFF after 1 corrective unicast(s)`), turning every reachable light off in **`< 2 s`** with zero Thread impact.
- **Philips Hue Green Power (ZGP):** `zigbee-host`/`zigbee-ncp` includes Green Power support, but `< 20 ms` energy-harvested `RxOffset` is most reliable via a nearby GPPB mains router or Hue Bridge rather than direct coordinator reception.
- **Cross-Stack TX Arbitration (`TxArbiter`) & Hardware CCA**: Uses atomic `RadioHal::transmit_with_cca` (eliminating software CCA-then-TX TOCTOU races), an internal IEEE 802.15.4 CSMA-CA exponential backoff timer (`xorshift32`), and configurable `csma_guard_us` CSL window protection. Enforces `1:1` normal anti-starvation yield (`DEFAULT_MAX_CONSECUTIVE_THREAD_TX = 1`) with a `2×` hard starvation ceiling (`arbiter.rs:47, 2021`) and separates local CSL deferral from RF CCA failure so local deferrals do not burn CSMA retry budgets. **Scope boundary:** `TxArbiter` prevents *local coordinator* TX from trampling Thread CSL windows; autonomous Zigbee routers and end devices transmitting independently on the shared channel still rely on standard IEEE 802.15.4 CSMA-CA.

---

## 3. Memory & SRAM Budgets

All embedded crates (`ieee802154-core`, `esp32s3-bridge`, `multipan-rcp`) are strictly `#![no_std]` with **zero heap allocation** (`no alloc`):

| Structure | Size / Layout | Design Rationale |
|---|---|---|
| `PackedSlot` (`src_match.rs`) | **12 bytes** (compile-time `assert!(size_of::<PackedSlot>() == 12)`) | `addr_lo: u32`, `addr_hi: u32`, `meta: u32` (`pan_id:16 \| tag:8 \| dist_plus_1:8`). Robin Hood open addressing with O(1) lookup and zero pointer chasing; 256 slots fit in 3 KiB SRAM. |
| `PendingAckPlan` (`rcp.rs`) | Fixed `ack_frame: [u8; 64]` (`MAX_ACK_LEN = 64`) | Holds worst-case secured Thread 2015 Enh-Ack with CSL IE + MIC + FCS on the stack/struct with no dynamic allocation. |
| `PendingHeaderCache` (`rcp.rs`) | Fixed `hdr_bytes: [u8; 23]` + PAN/CSL snapshot | Avoids redundant header parsing and CSL phase math between `BCMATCH` and EOF. |
| `SpinelPacket` (`rcp.rs`) | `[MaybeUninit<u8>; 192]` (`MAX_SPINEL_PACKET_LEN = 192`, `rcp.rs:46`) + `len: u16` | Skips zero-initializing unused tail bytes on every RX/TX packet path while comfortably fitting v2 telemetry (`116 B`) and max Spinel payloads. |
| `SpscRing<const N: usize>` (`ring.rs`) | `head: CachePadded<AtomicUsize>` + `producer: CachePadded<ProducerMeta>` + `UnsafeCell<[u8; N]>` | `#[repr(align(64))]` `CachePadded` eliminates dual-core false sharing on ESP32-S3. Double-wrapped cursors (`0..2*N`) use 100% of `N` bytes without requiring `N` to be a power of two. `DualCdcBridge::split()` (`HOST_TX_CAP = HOST_RX_CAP = 2048`, `MAX_FRAME = 512` in `esp32s3-bridge/src/mux.rs:237-239`) splits the bridge into independent `UsbCoreHalf` and `RadioCoreHalf` (`Send`, `!Sync`, zero mutexes) with USB OUT NAK backpressure (`should_nak_usb_out`). Production ESP32-S3 FreeRTOS bridge firmware uses `8192 B` `RINGBUF_TYPE_NOSPLIT` TX/RX ringbuffers (`usb_uart_bridge_main.c`). |

---

## 4. Safety & Cryptographic Invariants

- **Minimal, Audited `#![no_std]` Crypto Dependencies**: Protocol parsers, CRC tables, SPSC rings, and hash tables are clean-room `#![no_std]` Rust; AES-128 block encryption, zeroization, and constant-time MAC verification are delegated to audited `#![no_std]` RustCrypto crates (`aes`, `zeroize`, `subtle`).
- **Minimal, Audited `unsafe`**:
  - `esp32s3-bridge` enforces `#![deny(unsafe_op_in_unsafe_fn)]`.
  - `SpscRing<N>` is `Send` and deliberately `!Sync`; concurrent lock-free access is only possible via `split(&mut self) -> (SpscProducer, SpscConsumer)`, where each handle is `Send + !Sync` and uses `Acquire`/`Release` atomic ordering to guarantee disjoint mutable access to ring slots.
  - `SpinelPacket` bounds-checks `total <= MAX_SPINEL_PACKET_LEN` before `copy_nonoverlapping` into `MaybeUninit<u8>` and only exposes `&buf[..len as usize]`.
- **ESP32-S3 Stack & FFI Hardening**:
  - The ESP32-S3 firmware enables `CONFIG_COMPILER_STACK_CHECK_MODE_NORM=y` for runtime stack-canary protection and performs compile-time `ZIGBEE_NCP_ESP32S3_HW_AES` signature checking across the C/Rust hardware-AES FFI boundary.
- **Cryptographic & Timing Invariants**:
  - `Aes128` wraps RustCrypto's `#![no_std]` `aes::Aes128Enc` constant-time backend (bitsliced fixslice software implementation on Cortex-M / generic targets and hardware AES-NI / ARMv8 crypto extensions where available), reusing pre-expanded round keys across frames. Both shipped ZBT-2 binaries already offload AES to hardware behind the cipher boundary: `RADIOAES` on EFR32MG24 and `aes-hw-esp32s3` on ESP32-S3.
  - Key schedules and sensitive key material are scrubbed via `zeroize` on `Drop` and per-IID soft-reset.
  - CCM* decryption verifies authentication tags in constant time via `subtle::ConstantTimeEq` and never releases unauthenticated plaintext on MIC mismatch.
  - Frame counters are checked monotonically per sender (with NV persistence hooks) to prevent replay attacks and reject counter exhaustion (`u32::MAX`).

---

## 5. Verification Scope & Limitations

- **Deterministic Harness vs. Real 2.4 GHz RF**: `virtual-rf-sim` is a **deterministic protocol & scheduling verification harness** covering exact 250 kbps airtime, half-duplex TX-blinds-RX, per-receiver spatial-reuse collisions, 192 µs ACK turnaround, CSMA-CA backoff, and end-to-end crypto/state-machine flows. Empirical scaling tests (`crates/virtual-rf-sim/tests/scaling_limits.rs`) verify the hard `SourceMatchTable<256>` boundary (256 direct sleepy-child slots, 0 Zigbee slots with `MAX_END_DEVICE_CHILDREN = 0`), clean-channel autonomous coexistence through 400+ normal devices (`7.5%` airtime), the IEEE 802.15.4 CSMA-CA saturation knee at ~20–25% airtime (~300 high-chatter devices / ~192 fps), and degradation even at 40 devices under 25% uncoordinated 2.4 GHz Wi-Fi interference. It does **not** model real-world 2.4 GHz RF propagation, multipath fading, capture effect, receiver sensitivity curves, or multi-hop relay amplification in physical buildings and is not a substitute for hardware RF testing. Live ZBT-2 production telemetry (`2026-12-13`) confirms that **airtime, packet rate & broadcast chatter** – not raw node count alone – govern single-PHY capacity: **76 aggregate devices** (42 Thread + 34 Zigbee on shared Ch 15 at 6 dBm) run cleanly at **`0.16%` CCA failure**, **`99.92%` Thread unicast MAC ACK**, **`0` Zigbee `APS_NO_ACK` (`0xB7`)**, and **`0` RCP resets** even under `~15 MAC pkt/s` Thread traffic (~75% broadcast from offline-node retries + 2 chatty power plugs), supporting a practical clean-channel envelope of **~150–200 aggregate devices** (`~200` confident ceiling for typical smart-home fleets) when steady-state traffic stays `< 10–15 pkt/s` combined and `< 5%` CCA fail (`0.16%` CCA fail at 76 live devices leaves wide headroom).
- **Local Coordinator Arbitration vs. Autonomous Routers**: Same-channel MultiPAN `TxArbiter` coordinates transmissions originating from the local MultiPAN radio so local Zigbee coordinator traffic does not trample Thread CSL windows. Autonomous Zigbee routers and end devices on the shared channel are outside the coordinator's scheduler and rely on standard IEEE 802.15.4 CSMA-CA.
- **Live Dual-Host Bake-Off & Silicon Verification (historical `v0.1.0` / `5a1bfd1` soak snapshot)**: `docker/Dockerfile.otbr-test` + `docker/Dockerfile.zoh-client` exercise stock `otbr-agent` (CDC 0 / `IID 0`) + stock `zigbee-herdsman` (`adapter: zoh`, CDC 1 / `IID 1`) concurrently over `otbr_stdio_bridge --zigbee-tcp 127.0.0.1:19999`, including hard `SIGKILL` crash + `SoftResetIid(Zigbee)` + clean reconnect while Thread stays Leader. Both Cortex-M33 `.gbl` (`open_multipan_zbt2.gbl`, `170,568 B` in the historical `v0.1.0` soak snapshot, via `firmware/efr32mg24-rail-shim/`) and ESP-IDF v5.4.1 ESP32-S3 `.bin` (`zbt2_multipan_bridge_ncp.bin`, `766,512 B` in the historical `v0.1.0` soak snapshot with 8 MB dual-OTA + automatic rollback, via `firmware/zbt2-stock-multipan/esp32s3/`) are built, ELF-gated in CI (`.github/workflows/firmware-build.yml`), and verified live on Connect ZBT-2 silicon (historical `v0.1.0` / `5a1bfd1` multi-day ZBT-2 production soak with Home Assistant ZHA + OTBR at `99.89%–99.92%` Thread MAC ACK, `0` Spinel/RCP timeouts, `0` FCS errors, `62 ms` post-restart Zigbee unicast, plus 16-channel `ot-ctl scan` in `4.92 s` and 16-channel `touchlink/scan` in `11.1 s` with `0` OTBR crashes). Optional non-EFR32 `RadioHal` ports (ESP32-H2 / nRF54L15) and bench oscilloscope sign-off remain next.

### 5.1 Capacity, Hard Firmware Limits & Empirical Scaling (`tests/scaling_limits.rs`)

Device capacity is governed by airtime, packet rate & broadcast chatter – not raw node count alone – and is bounded by three concrete limits:

1. **Hard Firmware & Protocol Table Caps:**
   - **`SourceMatchTable<256>` (`multipan-rcp`):** **256** total direct sleepy-child indirect-TX slots in SRAM (`12 B/slot` = 3 KiB, shared across Thread + Zigbee), with a per-IID MultiPAN cap of **`MAX_SRC_MATCH_PER_IID = 128`** (`src_match.rs:144`) so neither IID can exhaust the sibling's FPB entries (exceeding the cap returns `SrcMatchError::TableFull` / `SPINEL_STATUS_NOMEM`). With `MAX_END_DEVICE_CHILDREN = 0`, Zigbee SEDs attach to mains routers (**0** coordinator slots used).
   - **`TxArbiter` & `DualCdcBridge`:** 16-frame bounded TX queue per IID, **`64`** concurrent CSL windows (`MAX_CSL_WINDOWS = 64`, `arbiter.rs:13`), **`1:1` normal yield (`DEFAULT_MAX_CONSECUTIVE_THREAD_TX = 1`) with `2×` hard starvation ceiling (`arbiter.rs:47, 2021`)**, **`2 KiB` SPSC USB CDC rings (`HOST_TX_CAP = HOST_RX_CAP = 2048`, `MAX_FRAME = 512` in `esp32s3-bridge/src/mux.rs:237-239`)**, and **`8192 B` `RINGBUF_TYPE_NOSPLIT` FreeRTOS ringbuffers** on ESP32-S3 (`usb_uart_bridge_main.c`) with USB OUT NAK backpressure.
   - **Host / Protocol Tables:** Thread 1.3/1.4 caps active Thread Routers at **32 per partition**; `zigbee-host` tables are sized to `MAX_DEVICES = 256`, `MAX_NEIGHBORS = 256`, `MAX_SOURCE_ROUTE_DESTS = 256` (`adapter: zoh` host-side tables live in host RAM).

2. **Empirical `virtual-rf-sim` Scaling Sweep (Channel 15, 250 kbps, 10 s autonomous traffic + CSL + concurrent Siri 20-bulb / 10-Thread burst):**

| Workload / RF Profile | Verified Passing Range | Measured Breaking Point & Failure Mode |
| :--- | :--- | :--- |
| **Clean Ch 15 – Normal Smart-Home Chatter** *(0% Wi-Fi; 15 s ZB Link Status, 16 s Thread MLE, 20–30 s reports, 5 s Thread SED polls)* | **40 → 400+ devices** (`0.9% → 7.5%` airtime, `0` collisions, `0` dropped Enh-Acks; stays within SLOs even at `1,000` devices / `18.0%` airtime) | Normal smart-home chatter is only `~0.13 fps/device` (`< 1%` airtime at 40 devices); clean 1-hop airtime does not saturate until `> 1,000` normal devices. |
| **Clean Ch 15 – 6× High-Chatter** *(0% Wi-Fi; ~3 s power-plug reports, ~0.8 s SED polls)* | **40 → 200 devices** (`3.6% → 17.6%` airtime, `< 2%` CCA drops, `100%` burst delivery) | **Fails at 300 devices** (`26.0%` airtime, `~192 fps`, `2.14%` CSMA-CA CCA drops, `2.70%` RF collisions) – empirically pinpointing the IEEE 802.15.4 CSMA-CA saturation knee at **~20–25% channel utilization (`~150–200 fps`)**. |
| **Congested Ch 15 – 25% Uncoordinated 2.4 GHz Wi-Fi** *(normal chatter + uncoordinated 4 ms Wi-Fi bursts)* | **Unreliable even at 40 devices** | **Fails at 40 devices** (`1.0%` 802.15.4 airtime): uncoordinated Wi-Fi bursts collide mid-frame with unacknowledged Groupcasts (`10/20` ZB) and Thread unicasts (`8–9/10` TH). |

3. **When to Split onto Dual Radios:** Migrate to dual orthogonal radios (e.g., ZBT-2 + PoE SLZB-06) whenever **sustained CCA failures reach `>= 5%`**, **heavy broadcast storms or dense high-rate telemetry** saturate the channel, **FPB indirect drops** occur, or **p99 actuation latency exceeds `250 ms`**.

---

## 6. How Open-MultiPAN Differs from Nabu Casa's Legacy MultiPAN

Nabu Casa made a rational product decision to deprecate the original Silicon Labs MultiPAN add-on for mainstream users – **cross-channel MultiPAN is defeated by single-radio physics, and the old `cpcd` + `zigbeed` daemon stack added a fragile host failure domain.** Open-MultiPAN takes a fundamentally different architecture:

| Dimension | Nabu Casa's Deprecated Legacy MultiPAN (`cpcd`) | Open-MultiPAN (Same-Channel Dual-CDC) |
| :--- | :--- | :--- |
| **Where Multiplexing Happens** | Host userspace daemon chain (**`cpcd` + `zigbeed` + Silicon Labs MultiPAN add-on**) sharing one serial pipe | **Hardware-split on ZBT-2's ESP32-S3** into two independent USB CDC-ACM ports (`if00` Thread / `if02` Zigbee) – **zero custom HA add-ons** |
| **Host Stacks Required** | Custom MultiPAN add-on + `zigbeed` EZSP emulation | **Stock HA OTBR** (`if00`) + **stock Zigbee2MQTT** (`adapter: zstack` / `zoh`) OR **stock Home Assistant ZHA** (`radio_type: znp` via onboard ESP32-S3 `zigbee-ncp`) on `if02` |
| **Channel Policy** | Attempted continuous cross-channel switching (dropped frames, blown 192 µs Enh-Acks, broken SED polls) | **Dynamic home channel (`11..=26`) + two-party coordinated consensus (`PhyChan` / `0x3F01`) + bounded opportunistic micro-hopping** (`12 ms` listen / `20 ms` ceiling / `150 ms` cooldown, CSL-preemptible) – zero steady-state retuning, while OTBR `ot-ctl scan` & Zigbee `touchlink/scan` work natively |
| **Crash & Restart Isolation** | A `cpcd` or `zigbeed` hang takes down both Thread and Zigbee | Per-IID `SoftResetIid` + 250 ms DTR debounce: restarting ZHA or Z2M never drops a single Thread packet; MG24 crash recovers both IIDs in **`< 50 ms`** |
| **Radio Firmware & Source Match** | ~275+ KiB C++ RCP + NVM3 flash stalls + heap + 16–32 entry HW source-match table | **`170,568 B` (`~167 KiB`) `#![no_std]` Rust RCP `.gbl`** (zero heap, zero NVM3) + hardware `RADIOAES` DMA + 2-stage `BCMATCH` + 256-slot O(1) Robin Hood `SourceMatchTable` (`128`/IID cap) |
| **RF Coexistence, Fairness & Regulatory** | Unbounded host TX contention | Standard Mode 1 RSSI LBT/CCA (`-75 dBm`), `STORE_CRC`-only RX, `1:1` normal yield (`2×` hard starvation ceiling) Thread/Zigbee arbiter with CSL priority, per-IID TX power & region-aware ceiling (`<= 6 dBm` EU/default, `<= 8 dBm` US, `<= 0 dBm` Ch 26) |
| **Whole-Home Burst Protection** | None (Siri/Apple Home unicast storms saturate the shared radio) | On-chip Rust **`StormShaper`** in `zigbee-host` (Two-Gear 9 s BTT governor + unicast/groupcast coalescer; optional standalone **[z2m-storm-shaper](https://github.com/gregoreesmaa/z2m-storm-shaper)** JS extension for external adapters) |
