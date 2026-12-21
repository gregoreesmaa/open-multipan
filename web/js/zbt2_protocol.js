// SPDX-License-Identifier: MIT OR Apache-2.0
// ZBT-2 ESP32-S3 WebSerial control-plane protocol helpers (zero dependencies).
// Implements the 150 -> 300 -> 1200 baud-knock command mode, bridge probing,
// MG24 Gecko Bootloader ('bz') and ESP32-S3 ROM Download ('be') transitions,
// WebCrypto SHA-256 verification, and Home Assistant /dev/serial/by-id path formatting.

export const ZBT2_USB_FILTERS = Object.freeze([
  Object.freeze({ usbVendorId: 0x303a, usbProductId: 0x831a }), // ZBT-2 (Stock & Open-MultiPAN)
  Object.freeze({ usbVendorId: 0x303a, usbProductId: 0x0009 }), // ESP32-S3 USB-OTG ROM Download Mode
]);

export const MAGIC_BAUDS = Object.freeze([150, 300, 1200]);
export const MG24_BOOTLOADER_BAUD = 115200;
export const MULTIPAN_BAUD = 460800;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: false });

const VERSION_RE = /version\s+([^\r\n]+)/i;
const STATS_KV_RE = /([a-zA-Z0-9_]+)=([a-zA-Z0-9,_-]+)/g;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const MAC12_RE = /^[0-9A-F]{12}$/;

function defaultSleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function openWithRetry(port, baudRate, sleepFn, retries = 1, retryDelayMs = 120) {
  let lastError = null;
  for (let attempt = 0; attempt <= retries; attempt += 1) {
    try {
      await port.open({ baudRate });
      return;
    } catch (err) {
      lastError = err;
      if (attempt < retries) {
        try {
          await port.close();
        } catch {
          // Ignore close error before retry
        }
        await sleepFn(retryDelayMs);
      }
    }
  }
  throw new Error(`Failed to open ZBT-2 serial port at ${baudRate} baud: ${lastError?.message || lastError}`);
}

async function safeClose(port) {
  try {
    await port.close();
  } catch {
    // Ignore already-closed or disconnected-on-reset errors
  }
}

async function writeBytes(port, bytes) {
  const writer = port.writable.getWriter();
  try {
    await writer.write(bytes);
  } finally {
    writer.releaseLock();
  }
}

function createPortTextReader(port) {
  const reader = port.readable.getReader();
  let pendingRead = null;

  return {
    async readText(timeoutMs = 400) {
      const chunks = [];
      const deadline = Date.now() + timeoutMs;
      while (Date.now() < deadline) {
        const remaining = Math.max(1, deadline - Date.now());
        if (!pendingRead) {
          pendingRead = reader.read();
          pendingRead.catch(() => {});
        }
        const currentRead = pendingRead;
        let timerId = null;
        const timeoutPromise = new Promise((resolve) => {
          timerId = setTimeout(() => resolve({ timedOut: true }), remaining);
        });
        let result;
        try {
          result = await Promise.race([currentRead, timeoutPromise]);
        } catch (err) {
          if (pendingRead === currentRead) {
            pendingRead = null;
          }
          throw err;
        } finally {
          if (timerId !== null) {
            clearTimeout(timerId);
          }
        }
        if (!result || result.timedOut) {
          break;
        }
        if (pendingRead === currentRead) {
          pendingRead = null;
        }
        if (result.done) {
          break;
        }
        if (result.value && result.value.length > 0) {
          chunks.push(result.value instanceof Uint8Array ? result.value : new Uint8Array(result.value));
        }
      }

      let totalLen = 0;
      for (const c of chunks) {
        totalLen += c.length;
      }
      const merged = new Uint8Array(totalLen);
      let offset = 0;
      for (const c of chunks) {
        merged.set(c, offset);
        offset += c.length;
      }
      return textDecoder.decode(merged);
    },

    async release() {
      pendingRead = null;
      try {
        await reader.cancel();
      } catch {
        // Ignore
      }
      try {
        reader.releaseLock();
      } catch {
        // Ignore
      }
    },
  };
}

/**
 * Execute the ZBT-2 150 -> 300 -> 1200 baud-knock sequence using WebSerial open/wait/close
 * per step (with 1 retry per step). Leaves the port open at 1200 baud in command mode.
 * NEVER opens 460800 baud.
 *
 * @param {SerialPort} port
 * @param {{ stepDelayMs?: number, retryDelayMs?: number, sleepFn?: (ms: number) => Promise<void> }} [options]
 */
export async function baudKnockCommandMode(port, options = {}) {
  const {
    stepDelayMs = 80,
    retryDelayMs = 120,
    sleepFn = defaultSleep,
  } = options;

  // Ensure port starts closed before beginning the 150 -> 300 -> 1200 sequence
  if (port.readable || port.writable) {
    await safeClose(port);
    await sleepFn(stepDelayMs);
  }

  for (let i = 0; i < MAGIC_BAUDS.length; i += 1) {
    const baud = MAGIC_BAUDS[i];
    await openWithRetry(port, baud, sleepFn, 1, retryDelayMs);
    await sleepFn(stepDelayMs);
    if (i < MAGIC_BAUDS.length - 1) {
      await safeClose(port);
      await sleepFn(stepDelayMs);
    }
  }
}

/**
 * Parse raw responses from ZBT-2 bridge command mode ('i' info and 's' stats).
 * Distinguishes Open-MultiPAN vs Stock ZBT-2 vs wrong port (if02 returns empty).
 *
 * @param {string} infoText Raw response to 'i'
 * @param {string} [statsText=''] Raw response to 's'
 */
export function parseBridgeInfo(infoText = '', statsText = '') {
  const rawInfo = String(infoText || '');
  const rawStats = String(statsText || '');
  const combined = `${rawInfo}\n${rawStats}`.trim();

  // Strip stray command prompts when checking for empty response
  const stripped = combined.replace(/cmd>\s*/gi, '').trim();

  if (!stripped) {
    return {
      firmwareKind: 'wrong_port',
      version: null,
      variant: null,
      isOpenMultiPan: false,
      isStock: false,
      isPassthrough: false,
      isWrongPort: true,
      telemetry: Object.create(null),
      rawInfo,
      rawStats,
      errorMessage:
        'No response from ZBT-2 command mode. You likely selected the Zigbee port (if02) instead of the Thread/Control port (if00). Please pick the other ZBT-2 serial port and try again.',
    };
  }

  const telemetry = Object.create(null);
  const verMatch = VERSION_RE.exec(combined);
  const version = verMatch ? verMatch[1].trim() : null;
  if (version) {
    telemetry.version = version;
  }

  let hasOpenMultiPanStats = false;
  for (const match of combined.matchAll(STATS_KV_RE)) {
    const key = match[1];
    const val = match[2];
    if (key === 'usb_tx_drops' && val.includes(',')) {
      const [if00, if02] = val.split(',', 2);
      telemetry.usb_tx_drops_if00 = Number.parseInt(if00, 10);
      telemetry.usb_tx_drops_if02 = Number.parseInt(if02, 10);
      hasOpenMultiPanStats = true;
    } else {
      telemetry[key] = /^-?\d+$/.test(val) ? Number.parseInt(val, 10) : val;
      if (
        key === 'uart_tx_drops' ||
        key === 'nvs_writes' ||
        key === 'min_free_heap' ||
        key === 'variant'
      ) {
        hasOpenMultiPanStats = true;
      }
    }
  }

  const versionLooksOpenMultiPan = Boolean(version && /open-multipan/i.test(version));
  const looksLikeBridge = /USB2UART\s+bridge/i.test(combined) || Boolean(version);

  let firmwareKind = 'unknown';
  if (versionLooksOpenMultiPan || hasOpenMultiPanStats) {
    firmwareKind = 'open-multipan';
  } else if (looksLikeBridge) {
    firmwareKind = 'stock';
  }

  const variant = typeof telemetry.variant === 'string' ? telemetry.variant : null;

  return {
    firmwareKind,
    version,
    variant,
    isOpenMultiPan: firmwareKind === 'open-multipan',
    isStock: firmwareKind === 'stock',
    isPassthrough: variant === 'passthrough',
    isWrongPort: false,
    telemetry,
    rawInfo,
    rawStats,
    errorMessage: null,
  };
}

/**
 * Probe a ZBT-2 serial port via 150 -> 300 -> 1200 baud-knock and commands 'i', 's', 'x'.
 * Throws an actionable error (code: 'WRONG_PORT') if if02 was picked instead of if00.
 *
 * @param {SerialPort} port
 * @param {{ stepDelayMs?: number, readTimeoutMs?: number, sleepFn?: (ms: number) => Promise<void> }} [options]
 */
export async function probeZbt2Port(port, options = {}) {
  const {
    stepDelayMs = 80,
    readTimeoutMs = 400,
    sleepFn = defaultSleep,
  } = options;

  let textReader = null;
  await baudKnockCommandMode(port, { stepDelayMs, sleepFn });
  try {
    textReader = createPortTextReader(port);
    // Drain any initial "cmd> " prompt
    await textReader.readText(120);

    await writeBytes(port, textEncoder.encode('i'));
    await sleepFn(stepDelayMs);
    const infoText = await textReader.readText(readTimeoutMs);

    await writeBytes(port, textEncoder.encode('s'));
    await sleepFn(stepDelayMs);
    const statsText = await textReader.readText(readTimeoutMs);

    await writeBytes(port, textEncoder.encode('x'));
    await sleepFn(stepDelayMs);

    const parsed = parseBridgeInfo(infoText, statsText);
    if (parsed.isWrongPort) {
      const err = new Error(parsed.errorMessage);
      err.code = 'WRONG_PORT';
      throw err;
    }
    return parsed;
  } finally {
    await textReader?.release?.();
    await safeClose(port);
  }
}

/**
 * Enter EFR32MG24 Gecko Bootloader passthrough on CDC 0 (if00):
 *   150 -> 300 -> 1200 baud-knock -> send 'bz' -> close -> wait 250 ms -> reopen at 115200.
 * NEVER opens 460800 baud (which would auto-exit MG24 bootloader mode).
 *
 * @param {SerialPort} port
 * @param {{ stepDelayMs?: number, settleMs?: number, sleepFn?: (ms: number) => Promise<void> }} [options]
 * @returns {Promise<SerialPort>} Port open at 115200 baud in Gecko Bootloader passthrough
 */
export async function enterMg24Bootloader(port, options = {}) {
  const {
    stepDelayMs = 80,
    settleMs = 250,
    sleepFn = defaultSleep,
  } = options;

  await baudKnockCommandMode(port, { stepDelayMs, sleepFn });
  try {
    await writeBytes(port, textEncoder.encode('bz'));
    await sleepFn(stepDelayMs);
  } finally {
    await safeClose(port);
  }
  await sleepFn(settleMs);
  await openWithRetry(port, MG24_BOOTLOADER_BAUD, sleepFn, 1, 150);
  return port;
}

/**
 * Reboot ESP32-S3 into USB-OTG ROM Download Mode (303a:0009):
 *   150 -> 300 -> 1200 baud-knock -> send 'be' -> close port.
 *
 * @param {SerialPort} port
 * @param {{ stepDelayMs?: number, sleepFn?: (ms: number) => Promise<void> }} [options]
 */
export async function enterEsp32DownloadMode(port, options = {}) {
  const {
    stepDelayMs = 80,
    sleepFn = defaultSleep,
  } = options;

  await baudKnockCommandMode(port, { stepDelayMs, sleepFn });
  try {
    await writeBytes(port, textEncoder.encode('be'));
    await sleepFn(stepDelayMs);
  } catch (err) {
    const msg = String(err?.message || err || '');
    const isExpectedDisconnect =
      err?.name === 'NetworkError' ||
      /device has been lost|disconnected|break|framing/i.test(msg);
    if (!isExpectedDisconnect) {
      throw err;
    }
  } finally {
    await safeClose(port);
  }
}

/**
 * Compute lowercase 64-char SHA-256 hex digest using WebCrypto.
 * @param {Uint8Array | ArrayBuffer} bytes
 * @returns {Promise<string>}
 */
export async function sha256Hex(bytes) {
  const view = bytes instanceof Uint8Array
    ? bytes
    : bytes instanceof ArrayBuffer
      ? new Uint8Array(bytes)
      : Uint8Array.from(bytes);

  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('WebCrypto crypto.subtle is unavailable (HTTPS or localhost required)');
  }
  const digest = await subtle.digest('SHA-256', view);
  const digestBytes = new Uint8Array(digest);
  let hex = '';
  for (let i = 0; i < digestBytes.length; i += 1) {
    hex += digestBytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

/**
 * Fail-closed SHA-256 verification for downloaded firmware artifacts.
 * Throws if expectedHex is missing/malformed or does not match computed digest.
 *
 * @param {Uint8Array | ArrayBuffer} bytes
 * @param {string} expectedHex
 * @returns {Promise<{ ok: true, sha256: string }>}
 */
export async function verifySha256(bytes, expectedHex) {
  if (typeof expectedHex !== 'string') {
    throw new Error('SHA-256 verification failed: expected hash must be a 64-character hex string');
  }
  const normalized = expectedHex.trim().toLowerCase();
  if (!SHA256_HEX_RE.test(normalized)) {
    throw new Error(`SHA-256 verification failed: invalid expected hash "${expectedHex}"`);
  }
  const actual = await sha256Hex(bytes);
  if (actual !== normalized) {
    throw new Error(`SHA-256 mismatch: expected ${normalized}, got ${actual}`);
  }
  return { ok: true, sha256: actual };
}

/**
 * Normalize a MAC address (e.g. "aa:bb:cc:dd:ee:ff" or "AABBCCDDEEFF") to uppercase 12-hex <MAC12>.
 * @param {string} rawMac
 * @returns {string}
 */
export function normalizeMac12(rawMac) {
  if (typeof rawMac !== 'string') {
    throw new Error('MAC address must be a string');
  }
  const cleaned = rawMac.replace(/[:\-\s]/g, '').toUpperCase();
  if (!MAC12_RE.test(cleaned)) {
    throw new Error(`Invalid ESP32-S3 MAC address: "${rawMac}" (expected 12 hex characters)`);
  }
  return cleaned;
}

/**
 * Format exact Home Assistant /dev/serial/by-id paths and copy-pasteable OTBR / ZHA / Z2M snippets
 * for an Open-MultiPAN ZBT-2 with the given 12-hex MAC address.
 *
 * @param {string} mac12
 */
export function formatHaByIdPaths(mac12) {
  const mac = normalizeMac12(mac12);
  const threadById = `/dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_${mac}-if00`;
  const zigbeeById = `/dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_${mac}-if02`;

  const otbrSnippet = [
    '# OpenThread Border Router (OTBR) add-on configuration',
    `device: ${threadById}`,
    'baudrate: "460800"',
    'flow_control: false',
    'autoflash_firmware: false',
  ].join('\n');

  const zhaSnippet = [
    '# Home Assistant ZHA (Zigbee Home Automation)',
    '# Radio type: ZNP = Texas Instruments Z-Stack / ZNP',
    `Serial device path: ${zigbeeById}`,
    'Port speed: 460800',
    'Data flow control: none',
  ].join('\n');

  const z2mSnippet = [
    '# Zigbee2MQTT configuration.yaml',
    'serial:',
    `  port: ${zigbeeById}`,
    '  adapter: zstack',
    '  baudrate: 460800',
    '  rtscts: false',
  ].join('\n');

  return {
    mac12: mac,
    threadById,
    zigbeeById,
    otbrSnippet,
    zhaSnippet,
    z2mSnippet,
  };
}
