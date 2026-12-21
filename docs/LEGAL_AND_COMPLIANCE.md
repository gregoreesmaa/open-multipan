# Legal & Compliance Guide

This guide summarizes the licensing, binary redistribution, RF regulatory, and export-control boundaries for individual users and commercial adopters evaluating or integrating **Open-MultiPAN**. For component-by-component attributions, see [THIRD_PARTY_LICENSES.md](../THIRD_PARTY_LICENSES.md) and [NOTICE](../NOTICE).

> **Disclaimer:** This document is provided for engineering guidance only and does not constitute legal advice. Commercial adopters should review these obligations with qualified legal and regulatory counsel.

## Commercial Adopter 4-Step Checklist

### Step 1: Source Licensing & Attribution (`MIT OR Apache-2.0` vs. `Apache-2.0`)
- All original Open-MultiPAN source code (`crates/*`, `firmware/efr32mg24-rail-shim/*`, `scripts/*`, `web/*`, `udev/*`, and documentation) is dual-licensed under **MIT** ([LICENSE-MIT](../LICENSE-MIT)) or **Apache-2.0** ([LICENSE-APACHE](../LICENSE-APACHE)), at your option.
- **Exception (Apache-2.0 only):** Two upstream-derived files are licensed exclusively under **Apache-2.0**:
  1. `firmware/zbt2-stock-multipan/esp32s3/main/usb_uart_bridge_main.c`
  2. `firmware/zbt2-stock-multipan/efr32mg24/zbt2_openthread_rcp_multipan.yaml`
- If you redistribute binaries or source under Apache-2.0, preserve [LICENSE-APACHE](../LICENSE-APACHE), [NOTICE](../NOTICE), and any file-level `NOTICE OF MODIFICATION` headers (Apache-2.0 Section 4(b), 4(d)).
- Workspace Rust dependencies are enforced in CI (`deny.toml` and `scripts/check_licenses.py`) to permissive licenses only (`MIT`, `Apache-2.0`, `BSD-3-Clause`, `Unicode-3.0`).

### Step 2: Silicon Labs MSLA Binary Boundary (`.gbl` Firmware)
- Prebuilt `open_multipan_zbt2.gbl` images statically link **Silicon Labs Simplicity SDK** (`simplicity_sdk_2026.6.1`) and **RAIL (`librail`)**.
- Those linked Silicon Labs libraries are governed strictly by the **Silicon Labs Master Software License Agreement (MSLA)**, which restricts execution to **genuine Silicon Labs EFR32 hardware** and prohibits sublicensing.
- The MIT / Apache-2.0 licenses in this repository apply only to Open-MultiPAN's source code and do **not** re-license Silicon Labs SDK or RAIL object code.
- **Commercial action:** Do not redistribute Open-MultiPAN's prebuilt `.gbl` artifacts in a commercial product without confirming your own direct Silicon Labs MSLA rights and building the `.gbl` against your licensed Simplicity SDK installation.

### Step 3: RF Regulatory Compliance (FCC / ETSI / ISED)
- Home Assistant Connect ZBT-2 uses an external `+4.16 dBi` dipole antenna (FCC ID `2A8ZE04` / CE ETSI EN 300 328).
- Flashing unofficial firmware voids Nabu Casa's factory RF certification for the device.
- **Conservative defaults built into firmware:**
  - Boot default conducted TX power is **`+5 dBm`** (`+9.16 dBm` EIRP with the `+4.16 dBi` ZBT-2 dipole), remaining below both the EU ETSI EN 300 328 `10 dBm` EIRP uncoordinated limit and US FCC Part 15.247 limits out of the box.
  - Hard conducted TX ceiling is `10 dBm` on Channels 11-25, and Channel 26 (`2480 MHz`) is fail-closed clamped to `0 dBm` conducted to protect the `2483.5 MHz` restricted band edge.
- **Commercial action:** Any commercial product shipping this firmware must undergo independent RF compliance testing (FCC Part 15.247, ETSI EN 300 328, ISED RSS-247, or local equivalents) with its actual enclosure, antenna, and regional power tables.

### Step 4: Export Control & Encryption (`EAR` / Wassenaar)
- Open-MultiPAN implements standard IEEE 802.15.4 / Thread / Zigbee **AES-128-CCM*** authenticated encryption via RustCrypto `aes` and target hardware AES peripherals (`RADIOAES` on EFR32MG24, hardware AES on ESP32-S3).
- Under U.S. Export Administration Regulations (`15 CFR §§ 734.3(b)(3), 734.7(c)`) and the Wassenaar Arrangement General Software Note (GSN), publicly available open-source encryption software is not subject to the EAR upon public release.
- **Commercial action:** Commercial integrators incorporating this code into proprietary or closed-source products remain responsible for their own export classification (e.g., ECCN 5D002 / ENC self-classification or mass-market reporting) and local import/encryption laws.

## Clean-Room Provenance & Trademarks
- All protocol, scheduler, and bridge logic in `crates/*` was authored clean-room from public specifications; see [docs/SPEC_INDEX.md](SPEC_INDEX.md) for the complete specification list and file-level provenance matrix.
- *Home Assistant* and *Home Assistant Connect ZBT-2* are trademarks of Nabu Casa, Inc.; *Zigbee* and *Matter* are trademarks of the Connectivity Standards Alliance (CSA); *Thread* is a trademark of the Thread Group, Inc. All marks are used solely for nominative compatibility identification.
