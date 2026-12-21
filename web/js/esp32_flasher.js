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
export const ESP32_OTA_DATA_ADDR = 0x29000;
export const ESP32_APP_ADDR = 0x30000;
export const ESP32_MIN_UPGRADE_ADDR = 0x29000;

const RTC_CNTL_WDTWPROTECT_REG = 0x600080b0;
const RTC_CNTL_WDT_WKEY_VALUE = 0x50d83aa1;
const RTC_CNTL_WDTSTAGE0HOLD_REG = 0x6000809c;
const RTC_CNTL_WDTCONFIG0_REG = 0x60008098;
const RTC_CNTL_WDTCONFIG0_RESET = 0xd0001600;

/**
 * Convert a Uint8Array to a Latin-1 binary string (legacy esptool-js@0.4.x helper) without
 * hitting call-stack argument limits on large firmware images.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function uint8ArrayToBinaryString(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError('Expected Uint8Array');
  }
  const chunkSize = 0x8000;
  const parts = [];
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const sub = bytes.subarray(i, Math.min(i + chunkSize, bytes.length));
    parts.push(String.fromCharCode.apply(null, sub));
  }
  return parts.join('');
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
    baudRate = 460800,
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
    await espLoader.main();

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
        await espLoader.writeReg(RTC_CNTL_WDTWPROTECT_REG, RTC_CNTL_WDT_WKEY_VALUE);
        await espLoader.writeReg(RTC_CNTL_WDTSTAGE0HOLD_REG, 2000);
        try {
          await espLoader.writeReg(RTC_CNTL_WDTCONFIG0_REG, RTC_CNTL_WDTCONFIG0_RESET);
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
    try {
      await transport.disconnect();
    } catch {
      // Expected if ESP32-S3 already reset and disconnected USB
    }
  }
}
