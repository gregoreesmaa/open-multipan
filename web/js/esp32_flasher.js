// SPDX-License-Identifier: MIT OR Apache-2.0
// Thin wrapper around esptool-js for flashing Open-MultiPAN ESP32-S3 firmware on ZBT-2.
// Supports:
//   - Factory Install ('factory'): writes merged binary at 0x0
//   - Safe Upgrade ('upgrade'): writes ota_data_initial at 0x29000 + app at 0x30000
//     and structurally refuses any address < 0x29000 to protect bootloader, partition table, and NVS.

import { normalizeMac12 } from './zbt2_protocol.js';

export const ESPTOOL_CDN_URL = './vendor/esptool-js-0.7.1.bundle.js';

export const ESP32_FLASH_PARAMS = Object.freeze({
  flashMode: 'dio',
  flashSize: '8MB',
  flashFreq: '80m',
});

export const ESP32_FACTORY_ADDR = 0x0;
export const ESP32_PARTITION_TABLE_ADDR = 0x8000;
export const ESP32_PARTITION_TABLE_SIZE = 0x1000;
export const ESP32_OTA_DATA_ADDR = 0x29000;
export const ESP32_OTA_DATA_SIZE = 0x2000;
export const ESP32_APP_ADDR = 0x30000;
export const ESP32_APP_MAX_SIZE = 0x200000;
export const ESP32_MIN_UPGRADE_ADDR = 0x29000;
export const ESP32_FLASH_SIZE_BYTES = 0x800000;
export const ESP32_SECTOR_SIZE = 0x1000;

const ESP32_IMAGE_MAGIC = 0xe9;
const ESP32S3_CHIP_ID = 0x0009;
const ESP_APP_DESC_MAGIC = 0xabcd5432;
const ESP_PARTITION_MAGIC_0 = 0xaa;
const ESP_PARTITION_MAGIC_1 = 0x50;

const RTC_CNTL_WDTWPROTECT_REG = 0x600080b0;
const RTC_CNTL_WDT_WKEY_VALUE = 0x50d83aa1;
const RTC_CNTL_WDTSTAGE0HOLD_REG = 0x6000809c;
const RTC_CNTL_WDTCONFIG0_REG = 0x60008098;
const RTC_CNTL_OPTION1_REG = 0x6000812c;
// WDT_EN (BIT 31) | WDT_STG0=4 (0x40000000) | PROCPU_RESET_EN (BIT 11) | APPCPU_RESET_EN (BIT 12)
const RTC_CNTL_WDTCONFIG0_RESET = 0xc0001800;

const textEncoder = new TextEncoder();

const MD5_S = new Uint8Array([
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
  5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
]);

const MD5_K = Uint32Array.from({ length: 64 }, (_, i) =>
  Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000) >>> 0
);

function readUint16LE(bytes, offset) {
  return (bytes[offset] | (bytes[offset + 1] << 8)) >>> 0;
}

function readUint32LE(bytes, offset) {
  return (
    bytes[offset] |
    (bytes[offset + 1] << 8) |
    (bytes[offset + 2] << 16) |
    (bytes[offset + 3] << 24)
  ) >>> 0;
}

function wordToHexLE(word) {
  let out = '';
  for (let i = 0; i < 4; i += 1) {
    out += ((word >>> (i * 8)) & 0xff).toString(16).padStart(2, '0');
  }
  return out;
}

/**
 * Synchronous RFC 1321 MD5 hash (zero dependencies), returning 32-char lowercase hex.
 * Used as esptool-js calculateMD5Hash callback so ESP_SPI_FLASH_MD5 verification always runs.
 *
 * @param {Uint8Array | ArrayBuffer | ArrayLike<number> | string} input
 * @returns {string}
 */
export function md5Hex(input) {
  const bytes =
    input instanceof Uint8Array
      ? input
      : typeof input === 'string'
        ? textEncoder.encode(input)
        : input instanceof ArrayBuffer
          ? new Uint8Array(input)
          : Uint8Array.from(input);

  const origLen = bytes.length;
  const paddedLen = (((origLen + 8) >>> 6) + 1) << 6;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes, 0);
  padded[origLen] = 0x80;

  const bitLenLow = (origLen * 8) >>> 0;
  const bitLenHigh = Math.floor(origLen / 0x20000000) >>> 0;
  padded[paddedLen - 8] = bitLenLow & 0xff;
  padded[paddedLen - 7] = (bitLenLow >>> 8) & 0xff;
  padded[paddedLen - 6] = (bitLenLow >>> 16) & 0xff;
  padded[paddedLen - 5] = (bitLenLow >>> 24) & 0xff;
  padded[paddedLen - 4] = bitLenHigh & 0xff;
  padded[paddedLen - 3] = (bitLenHigh >>> 8) & 0xff;
  padded[paddedLen - 2] = (bitLenHigh >>> 16) & 0xff;
  padded[paddedLen - 1] = (bitLenHigh >>> 24) & 0xff;

  let a0 = 0x67452301;
  let b0 = 0xefcdab89;
  let c0 = 0x98badcfe;
  let d0 = 0x10325476;
  const m = new Uint32Array(16);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let j = 0; j < 16; j += 1) {
      const idx = offset + j * 4;
      m[j] =
        (padded[idx] |
          (padded[idx + 1] << 8) |
          (padded[idx + 2] << 16) |
          (padded[idx + 3] << 24)) >>>
        0;
    }

    let a = a0;
    let b = b0;
    let c = c0;
    let d = d0;

    for (let i = 0; i < 64; i += 1) {
      let f;
      let g;
      if (i < 16) {
        f = ((b & c) | (~b & d)) >>> 0;
        g = i;
      } else if (i < 32) {
        f = ((d & b) | (~d & c)) >>> 0;
        g = (5 * i + 1) & 15;
      } else if (i < 48) {
        f = (b ^ c ^ d) >>> 0;
        g = (3 * i + 5) & 15;
      } else {
        f = (c ^ (b | ~d)) >>> 0;
        g = (7 * i) & 15;
      }
      const sum = (a + f + MD5_K[i] + m[g]) >>> 0;
      const s = MD5_S[i];
      const rot = ((sum << s) | (sum >>> (32 - s))) >>> 0;
      a = d;
      d = c;
      c = b;
      b = (b + rot) >>> 0;
    }

    a0 = (a0 + a) >>> 0;
    b0 = (b0 + b) >>> 0;
    c0 = (c0 + c) >>> 0;
    d0 = (d0 + d) >>> 0;
  }

  return wordToHexLE(a0) + wordToHexLE(b0) + wordToHexLE(c0) + wordToHexLE(d0);
}

/**
 * Validate an ESP32-S3 merged image intended for 0x0 (factory install).
 * Rejects app-only binaries, wrong chip IDs, missing partition tables, or oversized files.
 *
 * @param {Uint8Array} bytes
 */
export function validateEsp32MergedImage(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new Error('ESP32-S3 merged image must be a Uint8Array');
  }
  if (bytes.length < 0x30100 || bytes.length > ESP32_FLASH_SIZE_BYTES) {
    throw new Error(
      `Invalid ESP32-S3 merged image size: ${bytes.length} bytes (expected 0x30100..0x800000)`
    );
  }
  if (bytes[0] !== ESP32_IMAGE_MAGIC) {
    throw new Error(
      `Invalid ESP32-S3 merged image: expected bootloader magic 0xE9 at 0x0 (got 0x${bytes[0].toString(16)})`
    );
  }
  const bootChipId = readUint16LE(bytes, 12);
  if (bootChipId !== ESP32S3_CHIP_ID) {
    throw new Error(
      `Invalid ESP32-S3 merged image: expected ESP32-S3 chip ID 0x0009 at 0x0 (got 0x${bootChipId.toString(16)})`
    );
  }
  if (readUint32LE(bytes, 0x20) === ESP_APP_DESC_MAGIC) {
    throw new Error(
      'App-only binary detected in merged (0x0) slot. Pick the *_merged.bin image for Install.'
    );
  }
  if (
    bytes[ESP32_PARTITION_TABLE_ADDR] !== ESP_PARTITION_MAGIC_0 ||
    bytes[ESP32_PARTITION_TABLE_ADDR + 1] !== ESP_PARTITION_MAGIC_1
  ) {
    throw new Error(
      'Invalid ESP32-S3 merged image: missing partition table magic (0xAA 0x50) at 0x8000'
    );
  }
  if (bytes[ESP32_APP_ADDR] !== ESP32_IMAGE_MAGIC) {
    throw new Error(
      `Invalid ESP32-S3 merged image: expected app magic 0xE9 at 0x30000 (got 0x${bytes[ESP32_APP_ADDR].toString(16)})`
    );
  }
  const appChipId = readUint16LE(bytes, ESP32_APP_ADDR + 12);
  if (appChipId !== ESP32S3_CHIP_ID) {
    throw new Error(
      `Invalid ESP32-S3 merged image: expected ESP32-S3 chip ID 0x0009 at 0x30000 (got 0x${appChipId.toString(16)})`
    );
  }
  if (readUint32LE(bytes, ESP32_APP_ADDR + 0x20) !== ESP_APP_DESC_MAGIC) {
    throw new Error(
      'Invalid ESP32-S3 merged image: missing ESP_APP_DESC magic at 0x30020'
    );
  }
  return true;
}

/**
 * Validate an ESP32-S3 ota_data_initial.bin image intended for 0x29000.
 * Must be exactly 8192 bytes of 0xFF (rejects app/merged/truncated files).
 *
 * @param {Uint8Array} bytes
 */
export function validateEsp32OtaData(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new Error('ESP32-S3 OTA data image must be a Uint8Array');
  }
  if (bytes.length !== ESP32_OTA_DATA_SIZE) {
    throw new Error(
      `Invalid ota_data_initial.bin size: ${bytes.length} bytes (expected exactly ${ESP32_OTA_DATA_SIZE})`
    );
  }
  if (bytes[0] === ESP32_IMAGE_MAGIC) {
    throw new Error(
      'ESP32 executable image detected in ota_data (0x29000) slot. Pick ota_data_initial.bin instead.'
    );
  }
  for (let i = 0; i < bytes.length; i += 1) {
    if (bytes[i] !== 0xff) {
      throw new Error(
        `Invalid ota_data_initial.bin: expected all 0xFF bytes (found 0x${bytes[i].toString(16)} at 0x${i.toString(16)})`
      );
    }
  }
  return true;
}

/**
 * Validate an ESP32-S3 application binary intended for 0x30000 (ota_0).
 * Rejects merged/bootloader binaries, wrong chip IDs, and images > 2 MB.
 *
 * @param {Uint8Array} bytes
 */
export function validateEsp32AppImage(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new Error('ESP32-S3 app image must be a Uint8Array');
  }
  if (bytes.length < 256 || bytes.length > ESP32_APP_MAX_SIZE) {
    throw new Error(
      `Invalid ESP32-S3 app image size: ${bytes.length} bytes (expected 256..${ESP32_APP_MAX_SIZE})`
    );
  }
  if (bytes[0] !== ESP32_IMAGE_MAGIC) {
    throw new Error(
      `Invalid ESP32-S3 app image: expected magic 0xE9 at 0x0 (got 0x${bytes[0].toString(16)})`
    );
  }
  const chipId = readUint16LE(bytes, 12);
  if (chipId !== ESP32S3_CHIP_ID) {
    throw new Error(
      `Invalid ESP32-S3 app image: expected ESP32-S3 chip ID 0x0009 (got 0x${chipId.toString(16)})`
    );
  }
  if (readUint32LE(bytes, 0x20) !== ESP_APP_DESC_MAGIC) {
    throw new Error(
      'Invalid ESP32-S3 app image: missing ESP_APP_DESC magic at 0x20 (merged or bootloader image picked instead of app .bin)'
    );
  }
  return true;
}

/**
 * Verify on-chip partition table read from 0x8000 contains Open-MultiPAN dual-OTA entries:
 *   - otadata at 0x29000 (size 0x2000)
 *   - ota_0   at 0x30000 (size 0x200000)
 *
 * @param {Uint8Array} tableBytes
 */
export function verifyOnChipPartitionTable(tableBytes) {
  if (!(tableBytes instanceof Uint8Array) || tableBytes.length < 64) {
    throw new Error('Failed to read on-chip partition table from 0x8000');
  }
  if (tableBytes[0] !== ESP_PARTITION_MAGIC_0 || tableBytes[1] !== ESP_PARTITION_MAGIC_1) {
    throw new Error(
      'On-chip partition table at 0x8000 is missing valid magic (0xAA 0x50). Use Install (0x0) instead of Upgrade.'
    );
  }

  let hasOtaData = false;
  let hasOta0 = false;
  const maxOffset = Math.min(tableBytes.length, ESP32_PARTITION_TABLE_SIZE) - 32;

  for (let off = 0; off <= maxOffset; off += 32) {
    const m0 = tableBytes[off];
    const m1 = tableBytes[off + 1];
    if (m0 === 0xff && m1 === 0xff) {
      break;
    }
    if (m0 !== ESP_PARTITION_MAGIC_0 || m1 !== ESP_PARTITION_MAGIC_1) {
      continue;
    }
    const type = tableBytes[off + 2];
    const subtype = tableBytes[off + 3];
    const pOffset = readUint32LE(tableBytes, off + 4);
    const pSize = readUint32LE(tableBytes, off + 8);
    let nameEnd = off + 12;
    while (nameEnd < off + 28 && tableBytes[nameEnd] !== 0) {
      nameEnd += 1;
    }
    let name = '';
    for (let i = off + 12; i < nameEnd; i += 1) {
      name += String.fromCharCode(tableBytes[i]);
    }

    if (
      pOffset === ESP32_OTA_DATA_ADDR &&
      pSize === ESP32_OTA_DATA_SIZE &&
      (name === 'otadata' || (type === 0x01 && subtype === 0x00))
    ) {
      hasOtaData = true;
    }
    if (
      pOffset === ESP32_APP_ADDR &&
      pSize === ESP32_APP_MAX_SIZE &&
      (name === 'ota_0' || (type === 0x00 && subtype === 0x10))
    ) {
      hasOta0 = true;
    }
  }

  if (!hasOtaData || !hasOta0) {
    throw new Error(
      'On-chip partition table does not match Open-MultiPAN dual-OTA layout (expected otadata at 0x29000/0x2000 and ota_0 at 0x30000/0x200000). Use Install (0x0) instead of Upgrade.'
    );
  }
  return true;
}

/**
 * Normalize MAC address returned by esptool-js (string like "aa:bb:cc:dd:ee:ff" or 6-byte array)
 * into uppercase 12-hex <MAC12>.
 * @param {string | Uint8Array | number[]} rawMac
 * @returns {string}
 */
export function normalizeEspMac(rawMac) {
  if (rawMac instanceof Uint8Array || Array.isArray(rawMac)) {
    if (rawMac.length !== 6) {
      throw new Error(`Invalid MAC byte length: ${rawMac.length} (expected 6)`);
    }
    const hex = Array.from(rawMac, (b) => (b & 0xff).toString(16).padStart(2, '0')).join('');
    return normalizeMac12(hex);
  }
  return normalizeMac12(rawMac);
}

/**
 * Build and validate the ESP32-S3 flash plan.
 * In 'upgrade' mode, structurally refuses ANY write address < 0x29000 so NVS (0x9000..0x28FFF),
 * partition table (0x8000), and bootloader (0x0) can never be overwritten.
 *
 * @param {'factory' | 'upgrade'} mode
 * @param {{ mergedBin?: Uint8Array, otaDataBin?: Uint8Array, appBin?: Uint8Array, segments?: Array<{ address: number, data: Uint8Array }> }} images
 */
export function buildEsp32FlashPlan(mode, images = {}) {
  if (mode !== 'factory' && mode !== 'upgrade') {
    throw new Error(`Unsupported ESP32 flash mode: "${mode}" (expected "factory" or "upgrade")`);
  }

  let segments;
  if (mode === 'factory') {
    if (!(images.mergedBin instanceof Uint8Array) || images.mergedBin.length === 0) {
      throw new Error('Factory install requires a non-empty mergedBin Uint8Array');
    }
    validateEsp32MergedImage(images.mergedBin);
    segments = [{ address: ESP32_FACTORY_ADDR, data: images.mergedBin }];
  } else {
    if (Array.isArray(images.segments)) {
      if (images.segments.length === 0) {
        throw new Error('Safe upgrade requires at least one flash segment');
      }
      segments = images.segments;
    } else {
      if (!(images.otaDataBin instanceof Uint8Array) || images.otaDataBin.length === 0) {
        throw new Error('Safe upgrade requires a non-empty otaDataBin Uint8Array');
      }
      if (!(images.appBin instanceof Uint8Array) || images.appBin.length === 0) {
        throw new Error('Safe upgrade requires a non-empty appBin Uint8Array');
      }
      segments = [
        { address: ESP32_OTA_DATA_ADDR, data: images.otaDataBin },
        { address: ESP32_APP_ADDR, data: images.appBin },
      ];
    }

    for (const seg of segments) {
      if (!Number.isInteger(seg.address) || seg.address < ESP32_MIN_UPGRADE_ADDR) {
        const addrHex = Number.isInteger(seg.address) ? `0x${seg.address.toString(16)}` : String(seg.address);
        throw new Error(
          `Refusing unsafe upgrade write at ${addrHex}: upgrade mode forbids writing below 0x${ESP32_MIN_UPGRADE_ADDR.toString(16)} to protect NVS and bootloader`
        );
      }
      if (!(seg.data instanceof Uint8Array) || seg.data.length === 0) {
        throw new Error(`Invalid segment payload at 0x${seg.address.toString(16)}`);
      }
      if (seg.address === ESP32_OTA_DATA_ADDR) {
        validateEsp32OtaData(seg.data);
      } else if (seg.address === ESP32_APP_ADDR) {
        validateEsp32AppImage(seg.data);
      }
    }
  }

  for (const seg of segments) {
    if (!Number.isInteger(seg.address) || seg.address < 0 || seg.address % ESP32_SECTOR_SIZE !== 0) {
      throw new Error(
        `Segment address 0x${Number(seg.address).toString(16)} is not 4 KB sector-aligned`
      );
    }
    if (seg.address + seg.data.length > ESP32_FLASH_SIZE_BYTES) {
      throw new Error(
        `Segment at 0x${seg.address.toString(16)} (${seg.data.length} bytes) exceeds 8 MB flash size`
      );
    }
  }

  const sorted = [...segments].sort((a, b) => a.address - b.address);
  for (let i = 1; i < sorted.length; i += 1) {
    const prev = sorted[i - 1];
    const curr = sorted[i];
    if (prev.address + prev.data.length > curr.address) {
      throw new Error(
        `Overlapping flash segments: 0x${prev.address.toString(16)}..0x${(prev.address + prev.data.length).toString(16)} overlaps 0x${curr.address.toString(16)}`
      );
    }
  }

  return {
    mode,
    flashMode: ESP32_FLASH_PARAMS.flashMode,
    flashSize: ESP32_FLASH_PARAMS.flashSize,
    flashFreq: ESP32_FLASH_PARAMS.flashFreq,
    segments,
  };
}

async function defaultEsptoolLoader() {
  return import(ESPTOOL_CDN_URL);
}

/**
 * Flash ESP32-S3 over WebSerial using esptool-js.
 *
 * @param {SerialPort} port WebSerial port (ESP32-S3 in ROM Download Mode 303a:0009)
 * @param {'factory' | 'upgrade'} mode
 * @param {{ mergedBin?: Uint8Array, otaDataBin?: Uint8Array, appBin?: Uint8Array }} images
 * @param {{
 *   baudRate?: number,
 *   romBaudRate?: number,
 *   onProgress?: (info: { fileIndex: number, written: number, total: number, percent: number }) => void,
 *   onLog?: (msg: string) => void,
 *   esptoolLoader?: () => Promise<{ ESPLoader: any, Transport: any }>
 * }} [options]
 * @returns {Promise<{ mac12: string, needsManualReplug: boolean, mode: string, flashParams: typeof ESP32_FLASH_PARAMS, segmentsWritten: number }>}
 */
export async function flashEsp32S3(port, mode, images, options = {}) {
  const plan = buildEsp32FlashPlan(mode, images);
  const {
    baudRate = 115200,
    romBaudRate = 115200,
    onProgress = null,
    onLog = null,
    esptoolLoader = defaultEsptoolLoader,
  } = options;

  const { ESPLoader, Transport } = await esptoolLoader();
  const transport = new Transport(port, false);

  const terminal = {
    clean() {},
    writeLine(data) {
      if (typeof onLog === 'function') {
        onLog(String(data));
      }
    },
    write(data) {
      if (typeof onLog === 'function') {
        onLog(String(data));
      }
    },
  };

  const espLoader = new ESPLoader({
    transport,
    baudrate: baudRate,
    romBaudrate: romBaudRate,
    terminal,
  });

  let mac12 = null;
  let needsManualReplug = false;

  try {
    const chipName = await espLoader.main('no_reset');
    const detectedChip = String(espLoader.chip?.CHIP_NAME || chipName || '').trim().toUpperCase();
    if (detectedChip !== 'ESP32-S3') {
      throw new Error(
        `Unsupported chip detected: "${detectedChip || 'unknown'}" (expected ESP32-S3). Aborting before flash write.`
      );
    }

    if (plan.mode === 'upgrade' && typeof espLoader.readFlash === 'function') {
      const ptBytes = await espLoader.readFlash(
        ESP32_PARTITION_TABLE_ADDR,
        ESP32_PARTITION_TABLE_SIZE
      );
      verifyOnChipPartitionTable(ptBytes);
    }

    const rawMac = await espLoader.chip.readMac(espLoader);
    mac12 = normalizeEspMac(rawMac);

    // esptool-js >= 0.5 requires Uint8Array payloads in fileArray.
    const fileArray = plan.segments.map((seg) => ({
      address: seg.address,
      data: seg.data,
    }));

    await espLoader.writeFlash({
      fileArray,
      flashSize: plan.flashSize,
      flashMode: plan.flashMode,
      flashFreq: plan.flashFreq,
      eraseAll: false,
      compress: true,
      calculateMD5Hash: md5Hex,
      reportProgress: (fileIndex, written, total) => {
        if (typeof onProgress === 'function') {
          const percent = total > 0 ? Math.min(100, Math.round((written / total) * 100)) : 100;
          onProgress({ fileIndex, written, total, percent });
        }
      },
    });

    // Attempt clean reboot (prefer chip watchdogReset or direct ESP32-S3 RTC WDT register reset).
    // On USB-OTG ROM Download Mode (303a:0009), a clean reboot drops USB immediately and
    // re-enumerates as 303a:831a; hardReset() is a no-op on USB-OTG and esptool-js 0.7's
    // after('watchdog_reset') falls through to "Staying in bootloader", so writeReg() must run first.
    try {
      if (typeof espLoader.chip?.watchdogReset === 'function') {
        await espLoader.chip.watchdogReset(espLoader);
      } else if (typeof espLoader.writeReg === 'function') {
        await espLoader.writeReg(RTC_CNTL_OPTION1_REG, 0);
        await espLoader.writeReg(RTC_CNTL_WDTWPROTECT_REG, RTC_CNTL_WDT_WKEY_VALUE);
        await espLoader.writeReg(RTC_CNTL_WDTSTAGE0HOLD_REG, 2000);
        try {
          await espLoader.writeReg(RTC_CNTL_WDTCONFIG0_REG, RTC_CNTL_WDTCONFIG0_RESET);
          // A clean SLIP WRITE_REG ACK arrives in ~1 ms before the 13-22 ms RTC WDT fires,
          // so both clean return and immediate USB disconnect indicate a successful reboot.
        } catch {
          // Expected immediate USB disconnect as the ESP32-S3 resets
        }
      } else if (typeof espLoader.after === 'function') {
        await espLoader.after('watchdog_reset');
      } else {
        needsManualReplug = true;
      }
    } catch {
      needsManualReplug = true;
    }

    return {
      mac12,
      needsManualReplug,
      mode: plan.mode,
      flashParams: ESP32_FLASH_PARAMS,
      segmentsWritten: plan.segments.length,
    };
  } finally {
    let disconnectTimer = null;
    try {
      const disconnectPromise = Promise.resolve().then(() => transport.disconnect());
      disconnectPromise.catch(() => {});
      await Promise.race([
        disconnectPromise,
        new Promise((resolve) => {
          disconnectTimer = setTimeout(resolve, 2000);
        }),
      ]);
    } catch {
      // Expected if ESP32-S3 already reset and disconnected USB
    } finally {
      if (disconnectTimer !== null) {
        clearTimeout(disconnectTimer);
      }
    }
    try {
      await transport.reader?.cancel?.();
    } catch {
      // Ignore
    }
    try {
      transport.reader?.releaseLock?.();
    } catch {
      // Ignore
    }
    if (port?.readable || port?.writable) {
      try {
        await port.close();
      } catch {
        // Ignore already-closed or disconnected port
      }
    }
  }
}
