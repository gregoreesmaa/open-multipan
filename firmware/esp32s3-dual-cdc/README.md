# `esp32s3-dual-cdc` — ESP32-S3 Dual USB CDC-ACM Bridge Scaffold

> **Status:** Standalone bare-metal BSP scaffold (intentionally excluded from the root `Cargo.toml` workspace so host `cargo test --workspace` stays dependency-free and fast).

This directory wires the pure-Rust `#![no_std]` **`esp32s3-bridge`** multiplexer onto the **ESP32-S3** (Xtensa LX7 dual-core, `xtensa-esp32s3-none-elf`) inside Nabu Casa's **ZBT-2**, replacing host-side `cpcd` with two native USB CDC-ACM serial ports:

- **CDC 0 (`/dev/ttyACM0`)** → `HostPort::Thread` (Spinel IID 0, strict priority) for `otbr-agent`
- **CDC 1 (`/dev/ttyACM1`)** → `HostPort::Zigbee` (Spinel IID 1, 4:1 anti-starvation floor) for `zigbee-herdsman` / ZHA

## Architecture & Invariants (`src/main.rs`)

1. **Zero-Stack-Blowup Initialization & Lock-Free Dual-Core Split:**
   - `DualCdcBridge` (~11 KB) is placed in static RAM and initialized via `DualCdcBridge::init_in_place`, then split with `.split()` into `UsbCoreHalf` (Core 0 / PRO_CPU) and `RadioCoreHalf` (Core 1 / APP_CPU).
   - Both halves communicate exclusively through lock-free SPSC rings and release/acquire atomics — zero mutexes and zero heap allocation.
2. **Stack-Isolated DTR Falling-Edge Disconnect Recovery:**
   - Core 0 feeds `cdc.dtr()` / `cdc.rts()` into `UsbCoreHalf::on_control_line_state(port, dtr, rts)`.
   - On a DTR falling edge (e.g. `zigbee-herdsman` crashes or restarts), `on_host_disconnect(port)` flushes ONLY that port's decoder/rings and signals Core 1 via the atomic mailbox to inject Spinel `SoftResetIid` for that IID while the sibling Thread stack stays completely uninterrupted.
3. **Per-Endpoint USB OUT Backpressure (`!should_nak_usb_out`):**
   - Core 0 gates `cdc.read_packet` on `!usb_half.should_nak_usb_out(port)`.
   - When one port's host→radio SPSC ring reaches `HighWater` or `Full`, the ESP32-S3 USB-OTG controller hardware-NAKs ONLY that endpoint so flow control propagates back to the congested host daemon without dropping frames or blocking the sibling port.
4. **64-Byte USB Full-Speed ZLP Handling:**
   - `write_usb_in_with_zlp` chunks HDLC frames into 64-byte Full-Speed bulk packets and explicitly emits a 0-byte Zero-Length Packet (`cdc.write_packet(&[]).await`) whenever `encoded_len > 0 && encoded_len % 64 == 0`, preventing host OS CDC-ACM read stalls on exact-multiple frames.

## Building for ESP32-S3 Silicon

1. Install the Xtensa Rust toolchain via `espup install` and source `export-esp.sh` (or `export-esp.ps1`).
2. Create a board `Cargo.toml` depending on `esp32s3-bridge` (`default-features = false`), `esp-hal`, `esp-hal-embassy`, `embassy-executor`, `embassy-usb`, `embassy-futures`, `embassy-time`, `embedded-io-async`, and `static_cell`.
3. Update the `UART1` TX/RX/RTS/CTS GPIO pins in `src/main.rs` to match the ZBT-2 EFR32MG24 interconnect netlist.
4. Build and flash:
   ```bash
   cargo +esp build --release --target xtensa-esp32s3-none-elf
   espflash flash --monitor target/xtensa-esp32s3-none-elf/release/esp32s3-dual-cdc
   ```
