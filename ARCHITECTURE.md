# Open-MultiPAN Architecture

Open-MultiPAN is a zero-dependency, pure-Rust IEEE 802.15.4 Multi-PAN (Thread + Zigbee) architecture and virtual-RF simulation prototype designed to run both networks concurrently on a single 2.4 GHz radio without host-side `cpcd` indirection.

```
  [OTBR / Thread Host (IID 0)]      [zigbee-host (IID 1)]
               |                              |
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
                   or [virtual-rf-sim]
```

---

## 1. Workspace Crates

| Crate | `no_std` | Role |
|---|---|---|
| `ieee802154-core` | Yes (`default = []`) | IEEE 802.15.4-2015 MAC frame parser/builder (Imm-Ack, Enh-Ack, Header IEs, CSL IE), clean-room FIPS-197 AES-128 & CCM* (`L = 2`, all 8 security levels), IEEE 802.15.4 FCS-16 & PPP FCS-16, Multi-IID Spinel & HDLC-Lite codec. |
| `esp32s3-bridge` | Yes (`default = []`) | Hardware-abstracted dual-CDC USB bridge firmware core replacing host `cpcd`. Multiplexes `HostPort::Thread` (`IID 0`) and `HostPort::Zigbee` (`IID 1`) onto a single HDLC-Lite RCP link over lock-free SPSC rings with fair scheduling and high-water backpressure. |
| `multipan-rcp` | Yes (`default = []`) | Same-channel promiscuous Multi-PAN RCP. Implements `RadioHal`, O(1) SRAM `SourceMatchTable`, `BCMATCH` pre-EOF Imm-Ack/Enh-Ack synthesis, CSL-aware `TxArbiter`, and stack-isolated per-IID soft reset (`SPINEL_RESET_STACK`). |
| `zigbee-host` | `std` | Zigbee PRO Coordinator Host speaking Multi-IID Spinel (`IID 1`). Enforces `MAX_END_DEVICE_CHILDREN = 0`, ZCL `disable_default_response = true`, NWK/APS AES-128-CCM* security, Many-to-One source routing (`MTORR` / `Route Record`), and a `StormShaper` to protect Thread airtime. |
| `virtual-rf-sim` | `std` | Deterministic microsecond-accurate 2.4 GHz half-duplex RF medium simulator (`VirtualRfMedium`), 35 simulated COTS nodes (20 Zigbee bulbs, 10 Thread nodes, 5 SEDs), stress scenarios, Wireshark PCAP exporter (`LINKTYPE_IEEE802_15_4_WITHFCS = 195`), and `--bench` hot-path micro-benchmarks. |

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
- **Prototype Wire Scope vs. Stock `otbr-agent`**: In the current simulation prototype, `PROP_STREAM_RAW` carries bare PSDU bytes. Drop-in interoperability with stock `otbr-agent` requires adding full Spinel `PROP_STREAM_RAW` metadata framing (PSDU length + RSSI/LQI/timestamp), returning `SPINEL_STATUS_UNIMPLEMENTED` for unknown properties, and emitting async TX-done / ACK / FPB confirmation frames.

### 2.2 HDLC-Lite Transport (RFC 1662 / OpenThread)
Frames on the bridge-to-RCP link use:

```
[0x7E] <escaped Spinel payload> <escaped FCS16-LE> [0x7E]
```

- **Delimiters & Escapes**: `HDLC_FLAG = 0x7E`, `HDLC_ESCAPE = 0x7D`, XOR mask `0x20`. Escaped bytes: `0x7E`, `0x7D`, `0x11` (XON), `0x13` (XOFF), `0xF8` (OpenThread vendor special).
- **Integrity**: PPP FCS-16 (CRC-16/X-25, reflected polynomial `0x8408`, init `0xFFFF`, valid residue `HDLC_FCS_GOOD = 0xF0B8`) accelerated via a compile-time 256-entry `const` LUT.

### 2.3 IEEE 802.15.4-2015 Enh-Ack & `<192 us` Turnaround Budget
IEEE 802.15.4 mandates `aTurnaroundTime = 12 symbols = 192 us` (`A_TURNAROUND_TIME_US = 192`) between RX EOF and ACK TX start:

| Phase | Budget | Mechanism |
|---|---|---|
| Radio RX -> TX synth ramp-up | `40 us` | Reserved hardware margin (`192 - 152`). |
| CPU ACK synthesis + AES-128-CCM* | `<= 152 us` (`MAX_ACK_GEN_BUDGET_US`) | Pre-computed during mid-frame `BCMATCH` interrupt (`MultipanRcp::on_header_prefix`), before EOF arrives. |

At `BCMATCH` (once the MAC header prefix is clocked in, up to 23 bytes):
1. `parse_header_prefix` extracts FCF, addressing, and security header.
2. `SourceMatchTable` performs an O(1) lookup on `(Iid, pan_id, MatchAddr)` to set the Frame Pending Bit (FPB).
3. For Thread 2015 frames requesting ACK, `build_enh_ack_with_cipher` computes the CSL Phase IE (`csl_phase` relative to `csl_phase_ref_us` and `csl_period` in 160 us units) and runs AES-128-CCM* using the pre-expanded `Aes128` key schedule, storing the complete PSDU + FCS into `PendingAckPlan` and caching the prefix in `PendingHeaderCache`.
4. On EOF (`on_frame_received`), after verifying trailing IEEE 802.15.4 FCS-16, the pre-built ACK is handed directly to `RadioHal::transmit_at(rx_end_us + 192, plan.ack_bytes())` without re-parsing or re-encrypting.

### 2.4 Zigbee PRO NWK / APS & MultiPAN Coexistence
- **Security**: Zigbee NWK and APS frames use AES-128-CCM* (`L = 2`, 13-byte nonce: `src_ieee_le(8) || frame_counter_le(4) || sec_ctrl(1)`), with monotonic frame-counter replay rejection and `ZigBeeAlliance09` transport-key derivation (AES-MMO hash).
- **Zero Sleepy Children on Coordinator**: `MAX_END_DEVICE_CHILDREN = 0` advertises `end_device_capacity = false` in coordinator beacons so sleepy end devices attach to always-on mains routers rather than consuming coordinator source-match/indirect-TX slots.
- **Airtime Reduction**: ZCL commands default to `disable_default_response = true` (~40% Zigbee airtime reduction).
- **Storm Shaper (`storm_shaper.rs`)**:
  - 2-second token-bucket NWK broadcast limiter.
  - 100 ms multi-bulb Groupcast coalescer with state-aware deduplication. Note: APS Groupcast is unacknowledged at L3/L4 (trading per-device ACK certainty for burst relief on the shared 2.4 GHz channel) and pairs best with a staggered verification sweep for stubborn bulbs.
  - Paced APS unicast queue with bounded retries.
- **Cross-Stack TX Arbitration (`TxArbiter`)**: Protects Thread CSL RX/TX windows, schedules on frame boundaries, enforces anti-starvation (`DEFAULT_MAX_CONSECUTIVE_THREAD_TX`), and separates local CSL deferral from RF CCA failure so local deferrals do not burn CSMA retry budgets.

---

## 3. Memory & SRAM Budgets

All embedded crates (`ieee802154-core`, `esp32s3-bridge`, `multipan-rcp`) are strictly `#![no_std]` with **zero heap allocation** (`no alloc`):

| Structure | Size / Layout | Design Rationale |
|---|---|---|
| `PackedSlot` (`src_match.rs`) | **12 bytes** (compile-time `assert!(size_of::<PackedSlot>() == 12)`) | `addr_lo: u32`, `addr_hi: u32`, `meta: u32` (`pan_id:16 \| tag:8 \| dist_plus_1:8`). Robin Hood open addressing with O(1) lookup and zero pointer chasing; 128 slots fit in 1.5 KiB SRAM. |
| `PendingAckPlan` (`rcp.rs`) | Fixed `ack_frame: [u8; 64]` (`MAX_ACK_LEN = 64`) | Holds worst-case secured Thread 2015 Enh-Ack with CSL IE + MIC + FCS on the stack/struct with no dynamic allocation. |
| `PendingHeaderCache` (`rcp.rs`) | Fixed `hdr_bytes: [u8; 23]` + PAN/CSL snapshot | Avoids redundant header parsing and CSL phase math between `BCMATCH` and EOF. |
| `SpinelPacket` (`rcp.rs`) | `[MaybeUninit<u8>; 160]` (`MAX_SPINEL_PACKET_LEN = 160`) + `len: u16` | Skips zero-initializing unused tail bytes on every RX/TX packet path. |
| `SpscRing<const N: usize>` (`ring.rs`) | `head: CachePadded<AtomicUsize>` + `producer: CachePadded<ProducerMeta>` + `UnsafeCell<[u8; N]>` | `#[repr(align(64))]` `CachePadded` eliminates dual-core false sharing on ESP32-S3. Double-wrapped cursors (`0..2*N`) use 100% of `N` bytes without requiring `N` to be a power of two. Note: `DualCdcBridge` currently wraps both sides in a single struct for deterministic simulation; on real dual-core ESP32-S3 silicon, it will be split via `SpscRing::split()` into separate USB-core and Radio-core halves with USB NAK backpressure. |

---

## 4. Safety & Cryptographic Invariants

- **Zero External Runtime Dependencies**: Every protocol parser, CRC table, AES-128 block cipher, CCM* mode, SPSC ring, and hash table is clean-room Rust with no third-party crates.
- **Minimal, Audited `unsafe`**:
  - `esp32s3-bridge` enforces `#![deny(unsafe_op_in_unsafe_fn)]`.
  - `SpscRing<N>` is `Send` and deliberately `!Sync`; concurrent lock-free access is only possible via `split(&mut self) -> (SpscProducer, SpscConsumer)`, where each handle is `Send + !Sync` and uses `Acquire`/`Release` atomic ordering to guarantee disjoint mutable access to ring slots.
  - `SpinelPacket` bounds-checks `total <= MAX_SPINEL_PACKET_LEN` before `copy_nonoverlapping` into `MaybeUninit<u8>` and only exposes `&buf[..len as usize]`.
- **Cryptographic & Timing Invariants**:
  - `Aes128::encrypt_state` is a fully unrolled 10-round FIPS-197 implementation using **branchless SWAR `MixColumns` + a 256-byte S-box lookup table** with pre-expanded round keys (`[[u32; 4]; 11]`) reused across frames. It has zero secret-dependent branches and is constant-time on **cacheless Cortex-M33 MCUs**, but is **not** cache-timing-immune on cached desktop CPUs — production silicon should bind hardware AES-ECB peripherals.
  - Key schedules and sensitive key material use volatile zeroization on `Drop` and per-IID soft-reset.
  - CCM* decryption verifies authentication tags in constant time and never releases unauthenticated plaintext on MIC mismatch.
  - Frame counters are checked monotonically per sender (with NV persistence hooks) to prevent replay attacks and reject counter exhaustion (`u32::MAX`).
