# Open-MultiPAN Architecture

Open-MultiPAN is a clean-room Rust IEEE 802.15.4 Multi-PAN (Thread + Zigbee) firmware architecture and virtual-RF verification harness designed to run **stock `otbr-agent`** (Thread, `IID 0`) and **stock `zigbee-herdsman` (`adapter: zoh`, Zigbee2MQTT) or `zigpy-ziggurat` (ZHA)** (Zigbee, `IID 1`) concurrently on a single 2.4 GHz radio without host-side `cpcd` indirection.

```
  [Stock otbr-agent (IID 0)]    [Stock zigbee-herdsman (zoh / Z2M)
               |                 or zigpy-ziggurat (ZHA) (IID 1)]
        USB CDC-ACM 0                  USB CDC-ACM 1
               \                              /
             [esp32s3-bridge: DualCdcBridge (no_std)]
             (CachePadded SPSC rings + HDLC-Lite mux)
                               |
                    Single UART / SPI HDLC-Lite
                               |
             [multipan-rcp: MultipanRcp (no_std)]
             (BCMATCH Enh-Ack, SourceMatchTable, TxArbiter)
                               |
                        RadioHal trait
                               |
        [Hardware Radio (EFR32MG24 / ESP32-H2 / nRF54L15)]
          or [virtual-rf-sim (+ zigbee-host offline sim)]
```

---

## 1. Workspace Crates

| Crate | `no_std` | Role |
|---|---|---|
| `ieee802154-core` | Yes (`default = []`) | IEEE 802.15.4-2015 MAC frame parser/builder (Imm-Ack, Enh-Ack with `seq_num_suppression`, `dst_pan_id` compression, and `SecurityLevel` mirroring, Header IEs, CSL IE), constant-time AES-128 & CCM* (`L = 2`, all 8 security levels) backed by `#![no_std]` RustCrypto `aes` (`Aes128Enc`) + `zeroize` + `subtle`, slice-by-8 IEEE 802.15.4 FCS-16 & PPP FCS-16, Multi-IID Spinel (`PROP_STREAM_RAW` RX/TX metadata codec) & HDLC-Lite codec. |
| `esp32s3-bridge` | Yes (`default = []`) | Hardware-abstracted dual-CDC USB bridge firmware core replacing host `cpcd`. Multiplexes `HostPort::Thread` (`IID 0`) and `HostPort::Zigbee` (`IID 1`) onto a single HDLC-Lite RCP link over lock-free SPSC rings with true dual-core `DualCdcBridge::split()` (`UsbCoreHalf` + `RadioCoreHalf`, `Send`, `!Sync`, zero mutexes), fair scheduling, and USB OUT NAK backpressure (`should_nak_usb_out`). |
| `multipan-rcp` | Yes (`default = []`) | Same-channel promiscuous Multi-PAN RCP. Implements `RadioSpinel::Init()` handshake (`SPINEL_CAP_802_15_4_2450MHZ_OQPSK=24`, `SPINEL_CAP_CONFIG_RADIO=34`, `SPINEL_CAP_RCP_API_VERSION=64`, `SPINEL_CAP_RCP_MIN_HOST_API_VERSION=65`, `SPINEL_CAP_MAC_RAW=513`, `SPINEL_STATUS_UNIMPLEMENTED`), `PROP_STREAM_RAW` metadata, `poll_tx_with_spinel` / `build_tx_done_spinel` TX-done/ACK/FPB notifications, atomic `RadioHal::transmit_with_cca`, O(1) SRAM `SourceMatchTable`, `BCMATCH` pre-EOF Imm-Ack/Enh-Ack synthesis, CSL-aware `TxArbiter` with internal CSMA-CA exponential backoff (`xorshift32`) and configurable `csma_guard_us`, and stack-isolated per-IID soft reset (`SPINEL_RESET_STACK`). |
| `zigbee-host` | `std` | **Deterministic offline simulation/reference Zigbee 3.0 stack & `StormShaper` policy library** speaking Multi-IID Spinel (`IID 1`). Implements Permit-Join timer, BDB §10.1 Install-Code CRC-16 + MMO-128 derivation, TCLK exchange (`Request-Key`/`Transport-Key`/`Verify-Key`/`Confirm-Key`), router-mediated `Update-Device`, NV `incoming_frame_counters` export/restore, ZDO (`Node_Desc_rsp`, `Active_EP_rsp`, `Match_Desc_rsp`), full ZCL data types, fallible `try_encode_into` + `Display`/`Error`, `MAX_END_DEVICE_CHILDREN = 0`, ZCL `disable_default_response = true`, NWK/APS AES-128-CCM* security, Many-to-One source routing (`MTORR` / `Route Record`), and `StormShaper`. Production deployments run stock `zigbee-herdsman` (`adapter: zoh`, Zigbee2MQTT) or `zigpy-ziggurat` (ZHA) on CDC 1 for 3,500+ COTS devices. |
| `virtual-rf-sim` | `std` | **Deterministic protocol & scheduling verification harness** (not a substitute for real 2.4 GHz RF/Wi-Fi hardware testing): microsecond-accurate half-duplex RF medium model (`VirtualRfMedium`) with per-receiver spatial-reuse collisions, 35 simulated COTS nodes (20 Zigbee bulbs, 10 Thread nodes, 5 SEDs), stress scenarios, `otbr_stdio_bridge` (`--zigbee-chaos` and `--zigbee-tcp` for live `otbr-agent` + `zigbee-herdsman` Docker bake-offs), Wireshark PCAP exporter (`LINKTYPE_IEEE802_15_4_WITHFCS = 195`), and `--bench` hot-path micro-benchmarks. |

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
- **OpenThread `RadioSpinel::Init()` & Spinel Wire Capabilities**: Implements the `RadioSpinel::Init()` property handshake advertising `SPINEL_CAP_802_15_4_2450MHZ_OQPSK = 24`, `SPINEL_CAP_CONFIG_RADIO = 34`, `SPINEL_CAP_RCP_API_VERSION = 64`, `SPINEL_CAP_RCP_MIN_HOST_API_VERSION = 65`, and `SPINEL_CAP_MAC_RAW = 513`, returns `SPINEL_STATUS_UNIMPLEMENTED` on unknown properties, encodes/decodes `PROP_STREAM_RAW` RX/TX metadata (PSDU length, RSSI, LQI, noise floor, timestamp, channel, TX flags), and emits async TX-done / ACK / FPB confirmations via `poll_tx_with_spinel` / `build_tx_done_spinel`. Verified against live `otbr-agent` + `zigbee-herdsman` (`adapter: zoh`) via `otbr_stdio_bridge` in Docker (`docker/Dockerfile.otbr-test` + `docker/Dockerfile.zoh-client`); Cortex-M33 `.gbl` and ESP-IDF v5.4.1 ESP32-S3 `.bin` firmware artifacts are built and ELF-gated in CI, and physical RF bench soak on ZBT-2 silicon is next.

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
- **Storm Shaper (`storm_shaper.rs`)**:
  - 2-second token-bucket NWK broadcast limiter.
  - 100 ms multi-bulb Groupcast coalescer with state-aware deduplication. Note: APS Groupcast is unacknowledged at L3/L4 (trading per-device ACK certainty for burst relief on the shared 2.4 GHz channel) and pairs best with a staggered verification sweep for stubborn bulbs.
  - Paced APS unicast queue with bounded retries.
- **Cross-Stack TX Arbitration (`TxArbiter`) & Hardware CCA**: Uses atomic `RadioHal::transmit_with_cca` (eliminating software CCA-then-TX TOCTOU races), an internal IEEE 802.15.4 CSMA-CA exponential backoff timer (`xorshift32`), and configurable `csma_guard_us` CSL window protection. Enforces anti-starvation (`DEFAULT_MAX_CONSECUTIVE_THREAD_TX`) and separates local CSL deferral from RF CCA failure so local deferrals do not burn CSMA retry budgets. **Scope boundary:** `TxArbiter` prevents *local coordinator* TX from trampling Thread CSL windows; autonomous Zigbee routers and end devices transmitting independently on the shared channel still rely on standard IEEE 802.15.4 CSMA-CA.

---

## 3. Memory & SRAM Budgets

All embedded crates (`ieee802154-core`, `esp32s3-bridge`, `multipan-rcp`) are strictly `#![no_std]` with **zero heap allocation** (`no alloc`):

| Structure | Size / Layout | Design Rationale |
|---|---|---|
| `PackedSlot` (`src_match.rs`) | **12 bytes** (compile-time `assert!(size_of::<PackedSlot>() == 12)`) | `addr_lo: u32`, `addr_hi: u32`, `meta: u32` (`pan_id:16 \| tag:8 \| dist_plus_1:8`). Robin Hood open addressing with O(1) lookup and zero pointer chasing; 256 slots fit in 3 KiB SRAM. |
| `PendingAckPlan` (`rcp.rs`) | Fixed `ack_frame: [u8; 64]` (`MAX_ACK_LEN = 64`) | Holds worst-case secured Thread 2015 Enh-Ack with CSL IE + MIC + FCS on the stack/struct with no dynamic allocation. |
| `PendingHeaderCache` (`rcp.rs`) | Fixed `hdr_bytes: [u8; 23]` + PAN/CSL snapshot | Avoids redundant header parsing and CSL phase math between `BCMATCH` and EOF. |
| `SpinelPacket` (`rcp.rs`) | `[MaybeUninit<u8>; 160]` (`MAX_SPINEL_PACKET_LEN = 160`) + `len: u16` | Skips zero-initializing unused tail bytes on every RX/TX packet path. |
| `SpscRing<const N: usize>` (`ring.rs`) | `head: CachePadded<AtomicUsize>` + `producer: CachePadded<ProducerMeta>` + `UnsafeCell<[u8; N]>` | `#[repr(align(64))]` `CachePadded` eliminates dual-core false sharing on ESP32-S3. Double-wrapped cursors (`0..2*N`) use 100% of `N` bytes without requiring `N` to be a power of two. `DualCdcBridge::split()` splits the bridge into independent `UsbCoreHalf` and `RadioCoreHalf` (`Send`, `!Sync`, zero mutexes) with USB OUT NAK backpressure (`should_nak_usb_out`). |

---

## 4. Safety & Cryptographic Invariants

- **Minimal, Audited `#![no_std]` Crypto Dependencies**: Protocol parsers, CRC tables, SPSC rings, and hash tables are clean-room `#![no_std]` Rust; AES-128 block encryption, zeroization, and constant-time MAC verification are delegated to audited `#![no_std]` RustCrypto crates (`aes`, `zeroize`, `subtle`).
- **Minimal, Audited `unsafe`**:
  - `esp32s3-bridge` enforces `#![deny(unsafe_op_in_unsafe_fn)]`.
  - `SpscRing<N>` is `Send` and deliberately `!Sync`; concurrent lock-free access is only possible via `split(&mut self) -> (SpscProducer, SpscConsumer)`, where each handle is `Send + !Sync` and uses `Acquire`/`Release` atomic ordering to guarantee disjoint mutable access to ring slots.
  - `SpinelPacket` bounds-checks `total <= MAX_SPINEL_PACKET_LEN` before `copy_nonoverlapping` into `MaybeUninit<u8>` and only exposes `&buf[..len as usize]`.
- **Cryptographic & Timing Invariants**:
  - `Aes128` wraps RustCrypto's `#![no_std]` `aes::Aes128Enc` constant-time backend (bitsliced fixslice software implementation on Cortex-M / generic targets and hardware AES-NI / ARMv8 crypto extensions where available), reusing pre-expanded round keys across frames. Production radio MCUs may additionally bind hardware AES-ECB peripherals behind the cipher boundary.
  - Key schedules and sensitive key material are scrubbed via `zeroize` on `Drop` and per-IID soft-reset.
  - CCM* decryption verifies authentication tags in constant time via `subtle::ConstantTimeEq` and never releases unauthenticated plaintext on MIC mismatch.
  - Frame counters are checked monotonically per sender (with NV persistence hooks) to prevent replay attacks and reject counter exhaustion (`u32::MAX`).

---

## 5. Verification Scope & Limitations

- **Deterministic Harness vs. Real 2.4 GHz RF**: `virtual-rf-sim` is a **deterministic protocol & scheduling verification harness** covering exact 250 kbps airtime, half-duplex TX-blinds-RX, per-receiver spatial-reuse collisions, 192 µs ACK turnaround, CSMA-CA backoff, and end-to-end crypto/state-machine flows. Empirical scaling tests (`crates/virtual-rf-sim/tests/scaling_limits.rs`) verify the hard `SourceMatchTable<256>` boundary (256 direct sleepy-child slots, 0 Zigbee slots with `MAX_END_DEVICE_CHILDREN = 0`), clean-channel autonomous coexistence through 400+ normal devices (`7.5%` airtime), the IEEE 802.15.4 CSMA-CA saturation knee at ~20–25% airtime (~300 high-chatter devices / ~192 fps), and degradation even at 40 devices under 25% uncoordinated 2.4 GHz Wi-Fi interference. It does **not** model real-world 2.4 GHz RF propagation, multipath fading, capture effect, receiver sensitivity curves, or multi-hop relay amplification in physical buildings and is not a substitute for hardware RF testing.
- **Local Coordinator Arbitration vs. Autonomous Routers**: Same-channel MultiPAN `TxArbiter` coordinates transmissions originating from the local MultiPAN radio so local Zigbee coordinator traffic does not trample Thread CSL windows. Autonomous Zigbee routers and end devices on the shared channel are outside the coordinator's scheduler and rely on standard IEEE 802.15.4 CSMA-CA.
- **Live Dual-Host Bake-Off & Silicon Bring-Up**: `docker/Dockerfile.otbr-test` + `docker/Dockerfile.zoh-client` exercise stock `otbr-agent` (CDC 0 / `IID 0`) + stock `zigbee-herdsman` (`adapter: zoh`, CDC 1 / `IID 1`) concurrently over `otbr_stdio_bridge --zigbee-tcp 127.0.0.1:19999`, including hard `SIGKILL` crash + `SoftResetIid(Zigbee)` + clean reconnect while Thread stays Leader on Channel 15. Both Cortex-M33 `.gbl` (`open_multipan_zbt2.gbl`, via `firmware/efr32mg24-rail-shim/`) and ESP-IDF v5.4.1 ESP32-S3 `.bin` (`zbt2_multipan_bridge.bin`, via `firmware/zbt2-stock-multipan/esp32s3/`) firmware artifacts are built and ELF-gated in CI (`.github/workflows/firmware-build.yml`); physical RF bench soak on ZBT-2 silicon (plus optional non-EFR32 `RadioHal` ports such as ESP32-H2 / nRF54L15) is next.
