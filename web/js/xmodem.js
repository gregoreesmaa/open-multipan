// SPDX-License-Identifier: MIT OR Apache-2.0
// Pure-JS Gecko Bootloader XMODEM-CRC protocol engine (zero dependencies).
// Uses 128-byte blocks, CRC-16/XMODEM (poly 0x1021, init 0x0000, big-endian),
// and 8-bit sequence wraparound (1..255 -> 0 -> 1) required for ~170 KB .gbl images.

export const SOH = 0x01;
export const EOT = 0x04;
export const ACK = 0x06;
export const NAK = 0x15;
export const CAN = 0x18;
export const CRC_REQ = 0x43; // 'C'
export const PAD_BYTE = 0x1a;
export const BLOCK_SIZE = 128;
export const PACKET_SIZE = 133;
export const GBL_MAGIC = 0x03a617eb;
export const GBL_MIN_SIZE = 16;
export const GBL_MAX_SIZE = 1536 * 1024;

const textEncoder = new TextEncoder();

/**
 * Validate a Silicon Labs Gecko Bootloader (.gbl) firmware image.
 * Checks bounds (16 B .. 1.5 MB) and GBL header magic 0x03A617EB (little-endian: EB 17 A6 03).
 *
 * @param {Uint8Array} bytes
 */
export function validateGblImage(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new Error('MG24 firmware must be a Uint8Array (.gbl)');
  }
  if (bytes.length < GBL_MIN_SIZE || bytes.length > GBL_MAX_SIZE) {
    throw new Error(
      `Invalid .gbl size: ${bytes.length} bytes (expected ${GBL_MIN_SIZE}..${GBL_MAX_SIZE})`
    );
  }
  const magic =
    (bytes[0] | (bytes[1] << 8) | (bytes[2] << 16) | (bytes[3] << 24)) >>> 0;
  if (magic !== GBL_MAGIC) {
    throw new Error(
      `Invalid .gbl header magic: 0x${magic.toString(16).padStart(8, '0')} (expected 0x03a617eb)`
    );
  }
  return true;
}

/**
 * Compute CRC-16/XMODEM (poly 0x1021, init 0x0000, no reflection, no final XOR).
 * @param {Uint8Array | ArrayBuffer | ArrayLike<number>} input
 * @returns {number} Unsigned 16-bit CRC
 */
export function crc16Xmodem(input) {
  const bytes = input instanceof Uint8Array
    ? input
    : input instanceof ArrayBuffer
      ? new Uint8Array(input)
      : Uint8Array.from(input);

  let crc = 0x0000;
  for (let i = 0; i < bytes.length; i += 1) {
    crc ^= (bytes[i] & 0xff) << 8;
    for (let bit = 0; bit < 8; bit += 1) {
      if ((crc & 0x8000) !== 0) {
        crc = ((crc << 1) ^ 0x1021) & 0xffff;
      } else {
        crc = (crc << 1) & 0xffff;
      }
    }
  }
  return crc;
}

/**
 * Build a 133-byte XMODEM-CRC packet:
 *   [SOH, seq & 0xFF, (~seq) & 0xFF, ...128-byte payload (0x1A padded), crcHi, crcLo]
 *
 * @param {number} seq 8-bit sequence number (1..255 -> 0 -> 1)
 * @param {Uint8Array} block128 Payload slice of length 0..128
 * @returns {Uint8Array} 133-byte packet
 */
export function buildXmodemPacket(seq, block128) {
  if (!(block128 instanceof Uint8Array)) {
    throw new TypeError('block128 must be a Uint8Array');
  }
  if (block128.length > BLOCK_SIZE) {
    throw new RangeError(`XMODEM block length ${block128.length} exceeds ${BLOCK_SIZE} bytes`);
  }

  const seqByte = seq & 0xff;
  const compByte = (0xff - seqByte) & 0xff;

  const packet = new Uint8Array(PACKET_SIZE);
  packet[0] = SOH;
  packet[1] = seqByte;
  packet[2] = compByte;
  packet.fill(PAD_BYTE, 3, 3 + BLOCK_SIZE);
  packet.set(block128, 3);

  const payloadView = packet.subarray(3, 3 + BLOCK_SIZE);
  const crc = crc16Xmodem(payloadView);
  packet[3 + BLOCK_SIZE] = (crc >> 8) & 0xff;
  packet[3 + BLOCK_SIZE + 1] = crc & 0xff;
  return packet;
}

/**
 * Wrap a WebSerial SerialPort into a lightweight { read(timeoutMs), write(bytes), release() } IO adapter.
 * @param {SerialPort} port Open WebSerial port
 */
export function createWebSerialIo(port) {
  if (!port || !port.readable || !port.writable) {
    throw new Error('SerialPort must be open with readable and writable streams');
  }
  const reader = port.readable.getReader();
  const writer = port.writable.getWriter();
  let pendingRead = null;

  return {
    async write(bytes) {
      const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
      await writer.write(data);
    },

    async read(timeoutMs = 1000) {
      let timerId = null;
      try {
        if (!pendingRead) {
          pendingRead = reader.read();
          pendingRead.catch(() => {});
        }
        const currentRead = pendingRead;
        const timeoutPromise = new Promise((resolve) => {
          timerId = setTimeout(() => resolve({ timedOut: true }), timeoutMs);
        });
        let result;
        try {
          result = await Promise.race([currentRead, timeoutPromise]);
        } catch (err) {
          if (pendingRead === currentRead) {
            pendingRead = null;
          }
          throw err;
        }
        if (result && result.timedOut) {
          return null;
        }
        if (pendingRead === currentRead) {
          pendingRead = null;
        }
        if (!result || result.done) {
          throw new Error('Serial port stream closed unexpectedly');
        }
        return result.value instanceof Uint8Array ? result.value : new Uint8Array(result.value);
      } finally {
        if (timerId !== null) {
          clearTimeout(timerId);
        }
      }
    },

    async release() {
      pendingRead = null;
      try {
        await reader.cancel();
      } catch {
        // Ignore cancel errors on already-closed streams
      }
      try {
        reader.releaseLock();
      } catch {
        // Ignore
      }
      try {
        writer.releaseLock();
      } catch {
        // Ignore
      }
    },
  };
}

class BufferedByteReader {
  constructor(io) {
    this.io = io;
    this.queue = [];
  }

  _enqueue(chunk) {
    if (!chunk || chunk.length === 0) {
      return;
    }
    for (let i = 0; i < chunk.length; i += 1) {
      this.queue.push(chunk[i]);
    }
  }

  async readByte(timeoutMs) {
    if (this.queue.length > 0) {
      return this.queue.shift();
    }
    const deadline = Date.now() + timeoutMs;
    while (true) {
      const remaining = Math.max(1, deadline - Date.now());
      const chunk = await this.io.read(remaining);
      if (chunk && chunk.length > 0) {
        this._enqueue(chunk);
        return this.queue.shift();
      }
      if (Date.now() >= deadline) {
        return null;
      }
    }
  }
}

async function waitForPrompt(reader, io, prompt, {
  maxAttempts = 10,
  attemptTimeoutMs = 500,
  pokeBytes = null,
} = {}) {
  const textDecoder = new TextDecoder('utf-8', { fatal: false });
  let text = '';
  for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
    if (pokeBytes && pokeBytes.length > 0) {
      await io.write(pokeBytes);
    }
    const deadline = Date.now() + attemptTimeoutMs;
    while (Date.now() < deadline) {
      const remaining = Math.max(1, deadline - Date.now());
      const byte = await reader.readByte(remaining);
      if (byte === null) {
        break;
      }
      text += textDecoder.decode(Uint8Array.of(byte), { stream: true });
      if (text.includes(prompt)) {
        return text;
      }
    }
  }
  throw new Error(`Timed out waiting for Gecko Bootloader prompt "${prompt}" (received: ${JSON.stringify(text.slice(-120))})`);
}

async function waitForCrcReady(reader, timeoutMs = 10000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const remaining = Math.max(1, deadline - Date.now());
    const byte = await reader.readByte(remaining);
    if (byte === null) {
      continue;
    }
    if (byte === CRC_REQ) {
      return;
    }
    if (byte === CAN) {
      throw new Error('Gecko Bootloader aborted upload before transfer started (CAN)');
    }
  }
  throw new Error('Timed out waiting for XMODEM-CRC ready signal (\'C\') from Gecko Bootloader');
}

async function waitForControlByte(reader, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const remaining = Math.max(1, deadline - Date.now());
    const byte = await reader.readByte(remaining);
    if (byte === null) {
      return null;
    }
    if (byte === ACK || byte === NAK || byte === CAN) {
      return byte;
    }
  }
  return null;
}

/**
 * Flash a .gbl image to an EFR32MG24 running Silicon Labs Gecko Bootloader over XMODEM-CRC.
 *
 * Protocol flow:
 *   1. Send \r\n until "BL >" menu prompt appears.
 *   2. Send '1' (upload gbl) and wait for 'C' (XMODEM-CRC).
 *   3. Stream 128-byte packets (seq 1..255 -> 0 -> 1) with up to 10 NAK retries and CAN abort.
 *   4. Send EOT, wait for ACK, wait for "BL >", and send '2' (run/boot application).
 *
 * @param {{ read(timeoutMs?: number): Promise<Uint8Array | null>, write(bytes: Uint8Array): Promise<void> }} io
 * @param {Uint8Array} gblBytes Firmware image bytes (.gbl)
 * @param {(progress: { phase: string, block: number, totalBlocks: number, bytesSent: number, totalBytes: number, percent: number }) => void} [onProgress]
 * @param {{ maxRetries?: number, packetTimeoutMs?: number, promptAttempts?: number, promptTimeoutMs?: number, crcTimeoutMs?: number }} [options]
 */
export async function flashGeckoBootloader(io, gblBytes, onProgress = null, options = {}) {
  if (!io || typeof io.read !== 'function' || typeof io.write !== 'function') {
    throw new TypeError('io must provide async read(timeoutMs) and write(Uint8Array) methods');
  }
  if (!(gblBytes instanceof Uint8Array) || gblBytes.length === 0) {
    throw new Error('gblBytes must be a non-empty Uint8Array');
  }
  validateGblImage(gblBytes);

  const {
    maxRetries = 10,
    packetTimeoutMs = 5000,
    promptAttempts = 10,
    promptTimeoutMs = 500,
    crcTimeoutMs = 10000,
  } = options;

  const reader = new BufferedByteReader(io);
  const totalBlocks = Math.ceil(gblBytes.length / BLOCK_SIZE);
  const report = (phase, block, bytesSent) => {
    if (typeof onProgress === 'function') {
      const percent = totalBlocks > 0 ? Math.min(100, Math.round((block / totalBlocks) * 100)) : 100;
      onProgress({
        phase,
        block,
        totalBlocks,
        bytesSent,
        totalBytes: gblBytes.length,
        percent,
      });
    }
  };

  report('handshake', 0, 0);

  // 1. Wake Gecko Bootloader menu until "BL >"
  const crlf = textEncoder.encode('\r\n');
  const bootloaderBanner = await waitForPrompt(reader, io, 'BL >', {
    maxAttempts: promptAttempts,
    attemptTimeoutMs: promptTimeoutMs,
    pokeBytes: crlf,
  });

  // 2. Select option '1' (upload gbl) and wait for XMODEM-CRC 'C'
  await io.write(textEncoder.encode('1'));
  await waitForCrcReady(reader, crcTimeoutMs);

  // 3. Stream 128-byte blocks with 8-bit sequence wraparound (1..255 -> 0 -> 1)
  let seq = 1;
  for (let blockIdx = 0; blockIdx < totalBlocks; blockIdx += 1) {
    const start = blockIdx * BLOCK_SIZE;
    const end = Math.min(start + BLOCK_SIZE, gblBytes.length);
    const slice = gblBytes.subarray(start, end);
    const packet = buildXmodemPacket(seq, slice);

    let attempts = 0;
    while (attempts <= maxRetries) {
      await io.write(packet);
      const resp = await waitForControlByte(reader, packetTimeoutMs);
      if (resp === ACK) {
        break;
      }
      if (resp === CAN) {
        throw new Error(`XMODEM transfer aborted by receiver (CAN) at block ${blockIdx + 1}/${totalBlocks}`);
      }
      attempts += 1;
      if (attempts > maxRetries) {
        const reason = resp === NAK ? 'NAK' : 'timeout';
        throw new Error(
          `XMODEM block ${blockIdx + 1}/${totalBlocks} (seq ${seq}) failed after ${maxRetries} retries (last: ${reason})`
        );
      }
    }

    seq = (seq + 1) & 0xff;
    report('transfer', blockIdx + 1, end);
  }

  // 4. Send EOT and wait for ACK
  report('finalizing', totalBlocks, gblBytes.length);
  let eotAcked = false;
  for (let eotAttempt = 0; eotAttempt <= 3; eotAttempt += 1) {
    await io.write(Uint8Array.of(EOT));
    const resp = await waitForControlByte(reader, packetTimeoutMs);
    if (resp === ACK) {
      eotAcked = true;
      break;
    }
    if (resp === CAN) {
      throw new Error('XMODEM transfer aborted by receiver (CAN) after EOT');
    }
  }
  if (!eotAcked) {
    throw new Error('Gecko Bootloader did not ACK EOT after XMODEM transfer');
  }

  // 5. Wait for "BL >" menu prompt and verify upload did not abort before booting
  const postUpload = await waitForPrompt(reader, io, 'BL >', {
    maxAttempts: promptAttempts,
    attemptTimeoutMs: promptTimeoutMs,
    pokeBytes: crlf,
  });
  if (/aborted|error|invalid/i.test(postUpload)) {
    throw new Error(
      `Gecko Bootloader reported upload failure before boot: ${JSON.stringify(postUpload.trim().slice(-120))}`
    );
  }
  await io.write(textEncoder.encode('2'));

  report('done', totalBlocks, gblBytes.length);
  return {
    blocksSent: totalBlocks,
    bytesSent: gblBytes.length,
    bootloaderBanner,
  };
}
