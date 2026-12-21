// SPDX-License-Identifier: MIT OR Apache-2.0
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

import {
  SOH,
  EOT,
  ACK,
  NAK,
  CAN,
  CRC_REQ,
  PAD_BYTE,
  BLOCK_SIZE,
  PACKET_SIZE,
  crc16Xmodem,
  buildXmodemPacket,
  createWebSerialIo,
  validateGblImage,
  flashGeckoBootloader,
} from '../js/xmodem.js';

import {
  MAGIC_BAUDS,
  MG24_BOOTLOADER_BAUD,
  MULTIPAN_BAUD,
  baudKnockCommandMode,
  parseBridgeInfo,
  probeZbt2Port,
  enterMg24Bootloader,
  enterEsp32DownloadMode,
  sha256Hex,
  verifySha256,
  formatHaByIdPaths,
} from '../js/zbt2_protocol.js';

import {
  ESPTOOL_CDN_URL,
  ESP32_FLASH_PARAMS,
  ESP32_OTA_DATA_ADDR,
  ESP32_APP_ADDR,
  md5Hex,
  validateEsp32MergedImage,
  validateEsp32OtaData,
  validateEsp32AppImage,
  verifyOnChipPartitionTable,
  buildEsp32FlashPlan,
  flashEsp32S3,
} from '../js/esp32_flasher.js';

const enc = new TextEncoder();

// ---------------------------------------------------------------------------
// Valid synthetic firmware header builders (exercising real validators)
// ---------------------------------------------------------------------------
function makeValidGbl(length = 4 * BLOCK_SIZE + 17) {
  const bytes = new Uint8Array(length);
  for (let i = 0; i < length; i += 1) {
    bytes[i] = (i * 37 + 11) & 0xff;
  }
  // Silicon Labs GBL magic 0x03A617EB (LE: EB 17 A6 03)
  bytes[0] = 0xeb;
  bytes[1] = 0x17;
  bytes[2] = 0xa6;
  bytes[3] = 0x03;
  return bytes;
}

function makeValidOtaData() {
  return new Uint8Array(0x2000).fill(0xff);
}

function makeValidAppBin(length = 4096, chipId = 0x0009) {
  const bytes = new Uint8Array(length);
  bytes[0] = 0xe9;
  bytes[12] = chipId & 0xff;
  bytes[13] = (chipId >> 8) & 0xff;
  // ESP_APP_DESC_MAGIC_WORD 0xABCD5432 (LE: 32 54 CD AB) at 0x20
  bytes[0x20] = 0x32;
  bytes[0x21] = 0x54;
  bytes[0x22] = 0xcd;
  bytes[0x23] = 0xab;
  return bytes;
}

function writePartitionEntry(buf, offset, type, subtype, pOffset, pSize, name) {
  buf[offset] = 0xaa;
  buf[offset + 1] = 0x50;
  buf[offset + 2] = type;
  buf[offset + 3] = subtype;
  buf[offset + 4] = pOffset & 0xff;
  buf[offset + 5] = (pOffset >>> 8) & 0xff;
  buf[offset + 6] = (pOffset >>> 16) & 0xff;
  buf[offset + 7] = (pOffset >>> 24) & 0xff;
  buf[offset + 8] = pSize & 0xff;
  buf[offset + 9] = (pSize >>> 8) & 0xff;
  buf[offset + 10] = (pSize >>> 16) & 0xff;
  buf[offset + 11] = (pSize >>> 24) & 0xff;
  for (let i = 0; i < name.length && i < 15; i += 1) {
    buf[offset + 12 + i] = name.charCodeAt(i);
  }
}

function makeValidPartitionTable() {
  const pt = new Uint8Array(0x1000).fill(0xff);
  writePartitionEntry(pt, 0, 0x01, 0x02, 0x9000, 0x20000, 'nvs');
  writePartitionEntry(pt, 32, 0x01, 0x00, 0x29000, 0x2000, 'otadata');
  writePartitionEntry(pt, 64, 0x00, 0x10, 0x30000, 0x200000, 'ota_0');
  writePartitionEntry(pt, 96, 0x00, 0x11, 0x230000, 0x200000, 'ota_1');
  return pt;
}

function makeValidMergedBin(length = 0x30200) {
  const bytes = new Uint8Array(length);
  // Bootloader at 0x0 (ESP32-S3, NOT app desc magic at 0x20)
  bytes[0] = 0xe9;
  bytes[12] = 0x09;
  bytes[13] = 0x00;
  // Partition table at 0x8000
  bytes.set(makeValidPartitionTable(), 0x8000);
  // App header at 0x30000
  bytes[0x30000] = 0xe9;
  bytes[0x30000 + 12] = 0x09;
  bytes[0x30000 + 13] = 0x00;
  bytes[0x30000 + 0x20] = 0x32;
  bytes[0x30000 + 0x21] = 0x54;
  bytes[0x30000 + 0x22] = 0xcd;
  bytes[0x30000 + 0x23] = 0xab;
  return bytes;
}

// ---------------------------------------------------------------------------
// In-memory mock Gecko Bootloader stream for XMODEM-CRC tests
// ---------------------------------------------------------------------------
class MockGeckoBootloaderIo {
  constructor({ nakBlocks = new Map(), canAtBlock = null, postUploadBanner = null } = {}) {
    this.rxQueue = [];
    this.state = 'idle'; // idle -> menu -> upload -> post_upload -> booted
    this.receivedPayload = [];
    this.receivedSeqs = [];
    this.expectedSeq = 1;
    this.blockCounter = 0;
    this.nakBlocks = nakBlocks; // Map<1-based blockIndex, remainingNakCount>
    this.canAtBlock = canAtBlock;
    this.postUploadBanner =
      postUploadBanner ?? '\r\nSerial upload complete\r\nGecko Bootloader v2.04.03\r\nBL > ';
    this.booted = false;
  }

  _push(bytes) {
    this.rxQueue.push(bytes instanceof Uint8Array ? bytes : Uint8Array.from(bytes));
  }

  async read() {
    if (this.rxQueue.length === 0) {
      return null;
    }
    return this.rxQueue.shift();
  }

  async write(data) {
    if (this.state === 'idle') {
      if (data.length >= 1 && (data[0] === 0x0d || data[0] === 0x0a)) {
        this.state = 'menu';
        this._push(enc.encode('\r\nGecko Bootloader v2.04.03\r\n1. upload gbl\r\n2. run\r\nBL > '));
      }
      return;
    }

    if (this.state === 'menu') {
      if (data.length === 1 && data[0] === 0x31) {
        this.state = 'upload';
        this._push(enc.encode('\r\nbegin upload\r\n'));
        this._push(Uint8Array.of(CRC_REQ));
      }
      return;
    }

    if (this.state === 'upload') {
      if (data.length === 1 && data[0] === EOT) {
        this.state = 'post_upload';
        this._push(Uint8Array.of(ACK));
        this._push(enc.encode(this.postUploadBanner));
        return;
      }

      assert.equal(data.length, PACKET_SIZE, 'XMODEM packet must be 133 bytes');
      assert.equal(data[0], SOH, 'Packet must start with SOH');

      const seq = data[1];
      const comp = data[2];
      assert.equal((seq + comp) & 0xff, 0xff, 'Complement byte must equal 0xFF - seq');

      const payload = data.subarray(3, 3 + BLOCK_SIZE);
      const expectedCrc = crc16Xmodem(payload);
      const wireCrc = (data[131] << 8) | data[132];
      assert.equal(wireCrc, expectedCrc, 'Wire CRC-16 must match payload');

      const nextBlockNum = this.blockCounter + 1;
      if (this.canAtBlock === nextBlockNum) {
        this._push(Uint8Array.of(CAN));
        return;
      }

      const remainingNaks = this.nakBlocks.get(nextBlockNum) || 0;
      if (remainingNaks > 0) {
        this.nakBlocks.set(nextBlockNum, remainingNaks - 1);
        this._push(Uint8Array.of(NAK));
        return;
      }

      assert.equal(seq, this.expectedSeq, `Expected seq ${this.expectedSeq}, got ${seq}`);
      this.receivedSeqs.push(seq);
      this.receivedPayload.push(new Uint8Array(payload));
      this.blockCounter += 1;
      this.expectedSeq = (this.expectedSeq + 1) & 0xff;
      this._push(Uint8Array.of(ACK));
      return;
    }

    if (this.state === 'post_upload') {
      if (data.length === 1 && data[0] === 0x32) {
        this.state = 'booted';
        this.booted = true;
      }
    }
  }
}

// ---------------------------------------------------------------------------
// In-memory mock WebSerial SerialPort for zbt2_protocol tests
// ---------------------------------------------------------------------------
class MockWebSerialPort {
  constructor({ infoResponse = '', statsResponse = '', failOpenOnceAtBaud = null } = {}) {
    this.infoResponse = infoResponse;
    this.statsResponse = statsResponse;
    this.failOpenOnceAtBaud = failOpenOnceAtBaud;
    this.failedOnce = false;
    this.isOpen = false;
    this.baudHistory = [];
    this.writes = [];
    this.rxQueue = [];
    this.pendingReadResolve = null;
    this.readerAcquireCount = 0;
    this.readerCancelCount = 0;
    this.readerReleaseCount = 0;
    this.cmdModeActive = false;
    this.magicIdx = 0;
    this.readable = null;
    this.writable = null;
  }

  _pushRx(bytes) {
    if (this.pendingReadResolve) {
      const resolve = this.pendingReadResolve;
      this.pendingReadResolve = null;
      resolve({ value: bytes, done: false });
      return;
    }
    this.rxQueue.push(bytes);
  }

  async open({ baudRate }) {
    if (this.failOpenOnceAtBaud === baudRate && !this.failedOnce) {
      this.failedOnce = true;
      throw new Error('Transient busy error');
    }
    this.isOpen = true;
    this.baudHistory.push(baudRate);

    if (baudRate === MAGIC_BAUDS[this.magicIdx]) {
      this.magicIdx += 1;
      if (this.magicIdx === MAGIC_BAUDS.length) {
        this.cmdModeActive = true;
        this.magicIdx = 0;
        if (this.infoResponse || this.statsResponse) {
          this._pushRx(enc.encode('cmd> '));
        }
      }
    } else {
      this.magicIdx = baudRate === MAGIC_BAUDS[0] ? 1 : 0;
    }

    const self = this;
    this.readable = {
      getReader() {
        self.readerAcquireCount += 1;
        return {
          async read() {
            if (self.rxQueue.length > 0) {
              return { value: self.rxQueue.shift(), done: false };
            }
            return new Promise((resolve) => {
              self.pendingReadResolve = resolve;
            });
          },
          async cancel() {
            self.readerCancelCount += 1;
            if (self.pendingReadResolve) {
              const resolve = self.pendingReadResolve;
              self.pendingReadResolve = null;
              resolve({ value: undefined, done: true });
            }
          },
          releaseLock() {
            self.readerReleaseCount += 1;
          },
        };
      },
    };
    this.writable = {
      getWriter() {
        return {
          async write(bytes) {
            const text = new TextDecoder().decode(bytes);
            self.writes.push(text);
            if (!self.cmdModeActive) {
              return;
            }
            if (text === 'i' && self.infoResponse) {
              self._pushRx(enc.encode(self.infoResponse));
            } else if (text === 's' && self.statsResponse) {
              self._pushRx(enc.encode(self.statsResponse));
            } else if (text === 'x' || text === 'bz' || text === 'be') {
              self.cmdModeActive = false;
            }
          },
          releaseLock() {},
        };
      },
    };
  }

  async close() {
    this.isOpen = false;
    this.readable = null;
    this.writable = null;
  }
}

const noopSleep = async () => {};

// ---------------------------------------------------------------------------
// 1. XMODEM-CRC unit tests
// ---------------------------------------------------------------------------
describe('xmodem.js', () => {
  it('computes CRC-16/XMODEM known test vectors ("123456789" -> 0x31C3)', () => {
    assert.equal(crc16Xmodem(enc.encode('123456789')), 0x31c3);
    assert.equal(crc16Xmodem(new Uint8Array(0)), 0x0000);
    assert.equal(crc16Xmodem(new Uint8Array(128)), 0x0000);
    assert.equal(crc16Xmodem(Uint8Array.of(0x41)), 0x58e5);
  });

  it('builds XMODEM packets with 0x1A padding, complement byte, and seq wraparound 255 -> 0 -> 1', () => {
    const shortBlock = Uint8Array.of(0xde, 0xad, 0xbe, 0xef);
    const pkt = buildXmodemPacket(1, shortBlock);
    assert.equal(pkt.length, PACKET_SIZE);
    assert.equal(pkt[0], SOH);
    assert.equal(pkt[1], 1);
    assert.equal(pkt[2], 254);
    assert.deepEqual(Array.from(pkt.subarray(3, 7)), [0xde, 0xad, 0xbe, 0xef]);
    for (let i = 7; i < 3 + BLOCK_SIZE; i += 1) {
      assert.equal(pkt[i], PAD_BYTE);
    }
    const expectedCrc = crc16Xmodem(pkt.subarray(3, 3 + BLOCK_SIZE));
    assert.equal((pkt[131] << 8) | pkt[132], expectedCrc);

    // Verify wraparound across 300+ blocks: seq 1..255 -> 0 -> 1
    let seq = 1;
    const seen = [];
    for (let i = 0; i < 305; i += 1) {
      const p = buildXmodemPacket(seq, new Uint8Array(BLOCK_SIZE).fill(i & 0xff));
      assert.equal(p[1], seq);
      assert.equal(p[2], (0xff - seq) & 0xff);
      seen.push(p[1]);
      seq = (seq + 1) & 0xff;
    }
    assert.equal(seen[0], 1);
    assert.equal(seen[254], 255);
    assert.equal(seen[255], 0);
    assert.equal(seen[256], 1);
    assert.equal(seen[304], 49);

    // Rejects oversized block
    assert.throws(() => buildXmodemPacket(1, new Uint8Array(129)), RangeError);
  });

  it('flashes Gecko Bootloader happy path across 300+ blocks with seq wraparound', async () => {
    const totalBytes = 302 * BLOCK_SIZE + 17; // 303 blocks -> crosses 255 -> 0 -> 1
    const firmware = makeValidGbl(totalBytes);

    const mockIo = new MockGeckoBootloaderIo();
    const progressEvents = [];
    const result = await flashGeckoBootloader(mockIo, firmware, (p) => progressEvents.push(p), {
      promptTimeoutMs: 50,
      crcTimeoutMs: 200,
      packetTimeoutMs: 200,
    });

    assert.equal(result.blocksSent, 303);
    assert.equal(result.bytesSent, totalBytes);
    assert.equal(mockIo.booted, true);
    assert.equal(mockIo.receivedSeqs.length, 303);
    assert.equal(mockIo.receivedSeqs[0], 1);
    assert.equal(mockIo.receivedSeqs[254], 255);
    assert.equal(mockIo.receivedSeqs[255], 0);
    assert.equal(mockIo.receivedSeqs[256], 1);

    // Verify reassembled payload + 0x1A padding on final partial block
    const lastBlock = mockIo.receivedPayload[302];
    assert.deepEqual(
      Array.from(lastBlock.subarray(0, 17)),
      Array.from(firmware.subarray(302 * BLOCK_SIZE))
    );
    for (let i = 17; i < BLOCK_SIZE; i += 1) {
      assert.equal(lastBlock[i], PAD_BYTE);
    }

    assert.equal(progressEvents[0].phase, 'handshake');
    assert.equal(progressEvents.at(-1).phase, 'done');
    assert.equal(progressEvents.at(-1).percent, 100);
  });

  it('recovers from NAK retries up to maxRetries and fails when retries are exhausted', async () => {
    const firmware = makeValidGbl(3 * BLOCK_SIZE);

    // 2 NAKs on block 2 -> recovers cleanly
    const mockRecover = new MockGeckoBootloaderIo({ nakBlocks: new Map([[2, 2]]) });
    const okRes = await flashGeckoBootloader(mockRecover, firmware, null, {
      maxRetries: 10,
      promptTimeoutMs: 50,
      crcTimeoutMs: 200,
      packetTimeoutMs: 200,
    });
    assert.equal(okRes.blocksSent, 3);
    assert.equal(mockRecover.booted, true);

    // 11 NAKs on block 2 -> exceeds maxRetries=10 and throws
    const mockFail = new MockGeckoBootloaderIo({ nakBlocks: new Map([[2, 11]]) });
    await assert.rejects(
      () => flashGeckoBootloader(mockFail, firmware, null, {
        maxRetries: 10,
        promptTimeoutMs: 50,
        crcTimeoutMs: 200,
        packetTimeoutMs: 200,
      }),
      /failed after 10 retries/i
    );
  });

  it('aborts immediately on receiver CAN', async () => {
    const firmware = makeValidGbl(4 * BLOCK_SIZE);
    const mockCan = new MockGeckoBootloaderIo({ canAtBlock: 2 });
    await assert.rejects(
      () => flashGeckoBootloader(mockCan, firmware, null, {
        promptTimeoutMs: 50,
        crcTimeoutMs: 200,
        packetTimeoutMs: 200,
      }),
      /aborted by receiver \(CAN\)/i
    );
    assert.equal(mockCan.booted, false);
  });

  it('createWebSerialIo reuses single pendingRead across timeouts without dropping the next chunk', async () => {
    let readCallCount = 0;
    let activeResolve = null;

    const fakePort = {
      readable: {
        getReader() {
          return {
            read() {
              readCallCount += 1;
              if (activeResolve) {
                throw new Error('Concurrent reader.read() queued while previous read was still pending');
              }
              return new Promise((resolve) => {
                activeResolve = resolve;
              });
            },
            async cancel() {
              if (activeResolve) {
                const r = activeResolve;
                activeResolve = null;
                r({ value: undefined, done: true });
              }
            },
            releaseLock() {},
          };
        },
      },
      writable: {
        getWriter() {
          return {
            async write() {},
            releaseLock() {},
          };
        },
      },
    };

    const io = createWebSerialIo(fakePort);
    try {
      // First read times out -> pendingRead stays active
      const first = await io.read(15);
      assert.equal(first, null);
      assert.equal(readCallCount, 1);

      // Deliver chunk AFTER timeout and BEFORE next io.read() call
      const deliver = activeResolve;
      activeResolve = null;
      deliver({ value: Uint8Array.of(0x43, 0x06), done: false });

      // Next read MUST reuse the settled pendingRead and return the chunk without calling reader.read() again
      const second = await io.read(50);
      assert.deepEqual(Array.from(second), [0x43, 0x06]);
      assert.equal(readCallCount, 1);

      // Subsequent read starts a fresh reader.read(), times out once, then receives a chunk while waiting
      const third = await io.read(15);
      assert.equal(third, null);
      assert.equal(readCallCount, 2);

      const fourthPromise = io.read(100);
      assert.equal(readCallCount, 2);
      const deliver2 = activeResolve;
      activeResolve = null;
      deliver2({ value: Uint8Array.of(0x15), done: false });

      const fourth = await fourthPromise;
      assert.deepEqual(Array.from(fourth), [0x15]);
      assert.equal(readCallCount, 2);
    } finally {
      await io.release();
    }
  });

  it('createWebSerialIo throws immediately on stream EOF so flashGeckoBootloader aborts without busy-spinning', async () => {
    let readCalls = 0;
    const eofPort = {
      readable: {
        getReader() {
          return {
            async read() {
              readCalls += 1;
              return { value: undefined, done: true };
            },
            async cancel() {},
            releaseLock() {},
          };
        },
      },
      writable: {
        getWriter() {
          return {
            async write() {},
            releaseLock() {},
          };
        },
      },
    };

    const io = createWebSerialIo(eofPort);
    const startMs = Date.now();
    try {
      await assert.rejects(
        () =>
          flashGeckoBootloader(io, makeValidGbl(BLOCK_SIZE), null, {
            promptAttempts: 10,
            promptTimeoutMs: 5000,
            crcTimeoutMs: 10000,
            packetTimeoutMs: 5000,
          }),
        /Serial port stream closed unexpectedly/i
      );
      const elapsedMs = Date.now() - startMs;
      assert.equal(readCalls, 1, 'Must abort on the very first EOF read instead of spinning');
      assert.ok(elapsedMs < 500, `Expected immediate abort on EOF, took ${elapsedMs}ms`);
    } finally {
      await io.release();
    }
  });

  it('validateGblImage accepts valid 0x03A617EB header and rejects .bin or out-of-range files', () => {
    assert.equal(validateGblImage(makeValidGbl(256)), true);
    assert.throws(() => validateGblImage(makeValidAppBin(512)), /Invalid \.gbl header magic/i);
    assert.throws(() => validateGblImage(new Uint8Array(8)), /Invalid \.gbl size/i);
    assert.throws(() => validateGblImage(new Uint8Array(1536 * 1024 + 1)), /Invalid \.gbl size/i);
  });

  it('flashGeckoBootloader rejects "Serial upload aborted" before sending boot command', async () => {
    const firmware = makeValidGbl(2 * BLOCK_SIZE);
    const mockAborted = new MockGeckoBootloaderIo({
      postUploadBanner: '\r\nSerial upload aborted\r\nGecko Bootloader v2.04.03\r\nBL > ',
    });
    await assert.rejects(
      () =>
        flashGeckoBootloader(mockAborted, firmware, null, {
          promptTimeoutMs: 50,
          crcTimeoutMs: 200,
          packetTimeoutMs: 200,
        }),
      /upload failure before boot/i
    );
    assert.equal(mockAborted.booted, false);
  });
});

// ---------------------------------------------------------------------------
// 2. ZBT-2 protocol, SHA-256, and by-id formatter tests
// ---------------------------------------------------------------------------
describe('zbt2_protocol.js', () => {
  it('parseBridgeInfo distinguishes Open-MultiPAN (ncp & passthrough), Stock ZBT-2, and empty if02', () => {
    const omp = parseBridgeInfo(
      'USB2UART bridge\r\nversion 0.1.0-open-multipan\r\n',
      'usb_tx_drops=0,2 uart_tx_drops=0 uart_rx_ovf=0 nvs_writes=42 nvs_max_write_us=1850 min_free_heap=148224 reset_reason=1 variant=ncp\r\n'
    );
    assert.equal(omp.firmwareKind, 'open-multipan');
    assert.equal(omp.isOpenMultiPan, true);
    assert.equal(omp.isStock, false);
    assert.equal(omp.isWrongPort, false);
    assert.equal(omp.variant, 'ncp');
    assert.equal(omp.isPassthrough, false);
    assert.equal(omp.version, '0.1.0-open-multipan');
    assert.equal(omp.telemetry.usb_tx_drops_if00, 0);
    assert.equal(omp.telemetry.usb_tx_drops_if02, 2);
    assert.equal(omp.telemetry.nvs_writes, 42);

    const pt = parseBridgeInfo(
      'USB2UART bridge\r\nversion 0.1.0-open-multipan\r\n',
      'usb_tx_drops=0,0 uart_tx_drops=0 variant=passthrough\r\n'
    );
    assert.equal(pt.firmwareKind, 'open-multipan');
    assert.equal(pt.isOpenMultiPan, true);
    assert.equal(pt.variant, 'passthrough');
    assert.equal(pt.isPassthrough, true);

    const stock = parseBridgeInfo('USB2UART bridge\r\nversion 1.2.3\r\n', '');
    assert.equal(stock.firmwareKind, 'stock');
    assert.equal(stock.isStock, true);
    assert.equal(stock.isOpenMultiPan, false);
    assert.equal(stock.isPassthrough, false);
    assert.equal(stock.variant, null);
    assert.equal(stock.isWrongPort, false);
    assert.equal(stock.version, '1.2.3');

    const wrongPort = parseBridgeInfo('', '');
    assert.equal(wrongPort.firmwareKind, 'wrong_port');
    assert.equal(wrongPort.isWrongPort, true);
    assert.equal(wrongPort.isPassthrough, false);
    assert.equal(wrongPort.variant, null);
    assert.match(wrongPort.errorMessage, /if02/i);
    assert.match(wrongPort.errorMessage, /other ZBT-2 serial port/i);
  });

  it('baudKnockCommandMode retries transient open failure and enterMg24Bootloader never opens 460800', async () => {
    const port = new MockWebSerialPort({ failOpenOnceAtBaud: 300 });
    await enterMg24Bootloader(port, { stepDelayMs: 0, settleMs: 0, sleepFn: noopSleep });

    assert.deepEqual(port.baudHistory, [150, 300, 1200, MG24_BOOTLOADER_BAUD]);
    assert.equal(port.baudHistory.includes(MULTIPAN_BAUD), false);
    assert.deepEqual(port.writes, ['bz']);
    assert.equal(port.isOpen, true);
  });

  it('enterEsp32DownloadMode sends 150 -> 300 -> 1200, "be", and closes port', async () => {
    const port = new MockWebSerialPort();
    await enterEsp32DownloadMode(port, { stepDelayMs: 0, sleepFn: noopSleep });
    assert.deepEqual(port.baudHistory, [150, 300, 1200]);
    assert.deepEqual(port.writes, ['be']);
    assert.equal(port.isOpen, false);
  });

  it('enterEsp32DownloadMode tolerates NetworkError when ESP32-S3 disconnects immediately on "be"', async () => {
    const port = new MockWebSerialPort();
    const origOpen = port.open.bind(port);
    port.open = async (opts) => {
      await origOpen(opts);
      if (opts.baudRate === 1200) {
        port.writable = {
          getWriter() {
            return {
              async write() {
                const err = new Error('The device has been lost.');
                err.name = 'NetworkError';
                throw err;
              },
              releaseLock() {},
            };
          },
        };
      }
    };
    await enterEsp32DownloadMode(port, { stepDelayMs: 0, sleepFn: noopSleep });
    assert.deepEqual(port.baudHistory, [150, 300, 1200]);
    assert.equal(port.isOpen, false);
  });

  it('probeZbt2Port probes i/s/x and throws WRONG_PORT on silent if02', async () => {
    const ompPort = new MockWebSerialPort({
      infoResponse: 'USB2UART bridge\r\nversion 0.2.0-open-multipan\r\n',
      statsResponse: 'usb_tx_drops=0,0 uart_tx_drops=0 uart_rx_ovf=0 nvs_writes=5\r\n',
    });
    const res = await probeZbt2Port(ompPort, { stepDelayMs: 0, readTimeoutMs: 20, sleepFn: noopSleep });
    assert.equal(res.firmwareKind, 'open-multipan');
    assert.deepEqual(ompPort.writes, ['i', 's', 'x']);
    assert.equal(ompPort.readerAcquireCount, 1);
    assert.equal(ompPort.readerCancelCount, 1);
    assert.equal(ompPort.readerReleaseCount, 1);
    assert.equal(ompPort.isOpen, false);

    const if02Port = new MockWebSerialPort({ infoResponse: '', statsResponse: '' });
    await assert.rejects(
      () => probeZbt2Port(if02Port, { stepDelayMs: 0, readTimeoutMs: 20, sleepFn: noopSleep }),
      (err) => err.code === 'WRONG_PORT' && /other ZBT-2 serial port/i.test(err.message)
    );
    assert.equal(if02Port.isOpen, false);
  });

  it('verifySha256 passes on match and fails closed on mismatch or malformed hash', async () => {
    const abc = enc.encode('abc');
    const expected = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
    assert.equal(await sha256Hex(abc), expected);

    const ok = await verifySha256(abc, expected.toUpperCase());
    assert.deepEqual(ok, { ok: true, sha256: expected });

    await assert.rejects(
      () => verifySha256(abc, '0'.repeat(64)),
      /SHA-256 mismatch/i
    );
    await assert.rejects(
      () => verifySha256(abc, 'not-a-hash'),
      /invalid expected hash/i
    );
    await assert.rejects(
      () => verifySha256(abc, ''),
      /invalid expected hash/i
    );
  });

  it('formatHaByIdPaths formats exact /dev/serial/by-id paths and HA snippets', () => {
    const out = formatHaByIdPaths('aa:bb:cc:11:22:ff');
    assert.equal(out.mac12, 'AABBCC1122FF');
    assert.equal(
      out.threadById,
      '/dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_AABBCC1122FF-if00'
    );
    assert.equal(
      out.zigbeeById,
      '/dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_AABBCC1122FF-if02'
    );
    assert.match(out.otbrSnippet, /AABBCC1122FF-if00/);
    assert.match(out.otbrSnippet, /autoflash_firmware: false/);
    assert.match(out.zhaSnippet, /AABBCC1122FF-if02/);
    assert.match(out.z2mSnippet, /adapter: zstack/);

    assert.throws(() => formatHaByIdPaths('ZZZZ'), /Invalid ESP32-S3 MAC/);
  });

  it('parseBridgeInfo uses null-prototype telemetry to prevent __proto__ pollution', () => {
    const res = parseBridgeInfo(
      'USB2UART bridge\r\nversion 0.2.4-open-multipan\r\n',
      '__proto__=1337 constructor=42 uart_tx_drops=0\r\n'
    );
    assert.equal(Object.getPrototypeOf(res.telemetry), null);
    assert.equal(({}).polluted, undefined);
    assert.equal(res.telemetry.uart_tx_drops, 0);

    const wrong = parseBridgeInfo('', '');
    assert.equal(Object.getPrototypeOf(wrong.telemetry), null);
  });

  it('parses exact real-silicon Stock ZBT-2 (2026.12.0) and Open-MultiPAN v0.1.1 (version 1 + variant=ncp) wire transcripts', async () => {
    const stockInfo = 'USB2UART bridge\r\nversion 2026.12.0\r\n';
    const stockParsed = parseBridgeInfo(stockInfo, '');
    assert.equal(stockParsed.firmwareKind, 'stock');
    assert.equal(stockParsed.isStock, true);
    assert.equal(stockParsed.isOpenMultiPan, false);
    assert.equal(stockParsed.isPassthrough, false);
    assert.equal(stockParsed.version, '2026.12.0');
    assert.equal(stockParsed.variant, null);

    const stockPort = new MockWebSerialPort({ infoResponse: stockInfo, statsResponse: '' });
    const stockProbed = await probeZbt2Port(stockPort, { stepDelayMs: 0, readTimeoutMs: 20, sleepFn: noopSleep });
    assert.equal(stockProbed.firmwareKind, 'stock');
    assert.equal(stockProbed.version, '2026.12.0');
    assert.deepEqual(stockPort.writes, ['i', 's', 'x']);

    const ompInfo = 'USB2UART bridge\r\nversion 1\r\n';
    const ompStats =
      'usb_tx_drops=0,0 uart_tx_drops=0 uart_rx_ovf=0 nvs_writes=0 nvs_max_write_us=0 min_free_heap=154112 reset_reason=1 variant=ncp\r\n';
    const ompParsed = parseBridgeInfo(ompInfo, ompStats);
    assert.equal(ompParsed.firmwareKind, 'open-multipan');
    assert.equal(ompParsed.isOpenMultiPan, true);
    assert.equal(ompParsed.isStock, false);
    assert.equal(ompParsed.isPassthrough, false);
    assert.equal(ompParsed.version, '1');
    assert.equal(ompParsed.variant, 'ncp');
    assert.equal(ompParsed.telemetry.usb_tx_drops_if00, 0);
    assert.equal(ompParsed.telemetry.usb_tx_drops_if02, 0);
    assert.equal(ompParsed.telemetry.nvs_writes, 0);
    assert.equal(ompParsed.telemetry.min_free_heap, 154112);

    const ompPort = new MockWebSerialPort({ infoResponse: ompInfo, statsResponse: ompStats });
    const ompProbed = await probeZbt2Port(ompPort, { stepDelayMs: 0, readTimeoutMs: 20, sleepFn: noopSleep });
    assert.equal(ompProbed.firmwareKind, 'open-multipan');
    assert.equal(ompProbed.version, '1');
    assert.equal(ompProbed.variant, 'ncp');
    assert.deepEqual(ompPort.writes, ['i', 's', 'x']);
  });
});

// ---------------------------------------------------------------------------
// 3. ESP32-S3 flasher plan & wrapper tests
// ---------------------------------------------------------------------------
describe('esp32_flasher.js', () => {
  it('md5Hex matches RFC 1321 test vectors', () => {
    assert.equal(md5Hex(enc.encode('')), 'd41d8cd98f00b204e9800998ecf8427e');
    assert.equal(md5Hex(enc.encode('abc')), '900150983cd24fb0d6963f7d28e17f72');
    assert.equal(md5Hex(enc.encode('1234567890')), 'e807f1fcf82d132f9bb018ca6738a19f');
    assert.equal(md5Hex('abc'), '900150983cd24fb0d6963f7d28e17f72');
  });

  it('validateEsp32MergedImage accepts valid merged image and rejects app binary at 0x0', () => {
    assert.equal(validateEsp32MergedImage(makeValidMergedBin()), true);

    // App-only binary placed in 0x0 slot (padded to >= 0x30100) must be rejected
    const appInMergedSlot = makeValidAppBin(0x30200);
    assert.throws(
      () => validateEsp32MergedImage(appInMergedSlot),
      /App-only binary detected/i
    );

    // Too small
    assert.throws(() => validateEsp32MergedImage(new Uint8Array(1024)), /Invalid ESP32-S3 merged image size/i);

    // Missing partition table magic
    const noPt = makeValidMergedBin();
    noPt[0x8000] = 0x00;
    assert.throws(() => validateEsp32MergedImage(noPt), /partition table magic/i);
  });

  it('validateEsp32OtaData accepts 8192 B of 0xFF and rejects wrong size or 0xE9', () => {
    assert.equal(validateEsp32OtaData(makeValidOtaData()), true);
    assert.throws(() => validateEsp32OtaData(new Uint8Array(4096).fill(0xff)), /expected exactly 8192/i);
    assert.throws(() => validateEsp32OtaData(makeValidAppBin(8192)), /executable image detected/i);
    const badByte = makeValidOtaData();
    badByte[100] = 0x00;
    assert.throws(() => validateEsp32OtaData(badByte), /expected all 0xFF/i);
  });

  it('validateEsp32AppImage accepts valid ESP32-S3 app and rejects merged, >2 MB, or non-S3', () => {
    assert.equal(validateEsp32AppImage(makeValidAppBin(4096)), true);
    assert.throws(() => validateEsp32AppImage(makeValidMergedBin()), /missing ESP_APP_DESC magic/i);
    assert.throws(() => validateEsp32AppImage(makeValidAppBin(0x200001)), /Invalid ESP32-S3 app image size/i);
    assert.throws(() => validateEsp32AppImage(makeValidAppBin(4096, 0x0005)), /chip ID 0x0009/i);
  });

  it('buildEsp32FlashPlan builds factory (0x0) and safe upgrade (0x29000 + 0x30000) plans', () => {
    const merged = makeValidMergedBin();
    const factory = buildEsp32FlashPlan('factory', { mergedBin: merged });
    assert.equal(factory.mode, 'factory');
    assert.equal(factory.flashMode, 'dio');
    assert.equal(factory.flashSize, '8MB');
    assert.equal(factory.flashFreq, '80m');
    assert.deepEqual(factory.segments, [{ address: 0x0, data: merged }]);

    const otaData = makeValidOtaData();
    const app = makeValidAppBin(4096);
    const upgrade = buildEsp32FlashPlan('upgrade', { otaDataBin: otaData, appBin: app });
    assert.equal(upgrade.mode, 'upgrade');
    assert.deepEqual(upgrade.segments, [
      { address: ESP32_OTA_DATA_ADDR, data: otaData },
      { address: ESP32_APP_ADDR, data: app },
    ]);
  });

  it('buildEsp32FlashPlan structurally refuses any upgrade write below 0x29000, unaligned, or overlapping segments', () => {
    const dummy = Uint8Array.of(0xff);
    for (const forbiddenAddr of [0x0, 0x8000, 0x9000, 0x28fff, -1]) {
      assert.throws(
        () => buildEsp32FlashPlan('upgrade', { segments: [{ address: forbiddenAddr, data: dummy }] }),
        /forbids writing below 0x29000/i
      );
    }
    assert.throws(
      () => buildEsp32FlashPlan('upgrade', { segments: [{ address: 0x29100, data: dummy }] }),
      /not 4 KB sector-aligned/i
    );
    assert.throws(
      () =>
        buildEsp32FlashPlan('upgrade', {
          segments: [
            { address: 0x40000, data: new Uint8Array(0x2000) },
            { address: 0x41000, data: new Uint8Array(0x1000) },
          ],
        }),
      /Overlapping flash segments/i
    );
  });

  it('flashEsp32S3 reads/normalizes eFuse MAC, passes dio/8MB/80m + calculateMD5Hash + 115200 + main("no_reset"), checks partition table, and handles watchdog reset', async () => {
    let capturedFlashOpts = null;
    let capturedMainMode = null;
    let capturedLoaderOpts = null;
    let readFlashArgs = null;
    let afterMode = null;
    let disconnected = false;

    class MockTransport {
      constructor(port) {
        this.port = port;
      }
      async disconnect() {
        disconnected = true;
      }
    }

    class MockESPLoader {
      constructor(opts) {
        this.opts = opts;
        capturedLoaderOpts = opts;
        this.chip = {
          CHIP_NAME: 'ESP32-S3',
          async readMac() {
            return 'a0:b1:c2:d3:e4:f5';
          },
        };
      }
      async main(mode) {
        capturedMainMode = mode;
        return 'ESP32-S3';
      }
      async readFlash(addr, size) {
        readFlashArgs = [addr, size];
        return makeValidPartitionTable();
      }
      async writeFlash(opts) {
        capturedFlashOpts = opts;
        opts.reportProgress(0, 100, 100);
      }
      async after(mode) {
        afterMode = mode;
      }
    }

    const progress = [];
    const res = await flashEsp32S3(
      {},
      'upgrade',
      { otaDataBin: makeValidOtaData(), appBin: makeValidAppBin(4096) },
      {
        onProgress: (p) => progress.push(p),
        esptoolLoader: async () => ({ ESPLoader: MockESPLoader, Transport: MockTransport }),
      }
    );

    assert.equal(capturedLoaderOpts.baudrate, 115200);
    assert.equal(capturedMainMode, 'no_reset');
    assert.deepEqual(readFlashArgs, [0x8000, 0x1000]);
    assert.equal(res.mac12, 'A0B1C2D3E4F5');
    assert.equal(res.needsManualReplug, false);
    assert.equal(res.segmentsWritten, 2);
    assert.deepEqual(res.flashParams, ESP32_FLASH_PARAMS);
    assert.equal(capturedFlashOpts.flashMode, 'dio');
    assert.equal(capturedFlashOpts.flashSize, '8MB');
    assert.equal(capturedFlashOpts.flashFreq, '80m');
    assert.equal(capturedFlashOpts.calculateMD5Hash, md5Hex);
    assert.equal(capturedFlashOpts.fileArray[0].address, 0x29000);
    assert.ok(capturedFlashOpts.fileArray[0].data instanceof Uint8Array);
    assert.equal(capturedFlashOpts.fileArray[1].address, 0x30000);
    assert.ok(capturedFlashOpts.fileArray[1].data instanceof Uint8Array);
    assert.equal(afterMode, 'watchdog_reset');
    assert.equal(disconnected, true);
    assert.equal(progress.length, 1);
    assert.equal(progress[0].percent, 100);
  });

  it('flashEsp32S3 rejects non-ESP32-S3 chip (e.g. ESP32-C3) before calling writeFlash', async () => {
    let writeCalled = false;
    class MockTransport {
      async disconnect() {}
    }
    class MockWrongChipLoader {
      constructor() {
        this.chip = {
          CHIP_NAME: 'ESP32-C3',
          async readMac() {
            return 'aa:bb:cc:dd:ee:ff';
          },
        };
      }
      async main() {
        return 'ESP32-C3';
      }
      async writeFlash() {
        writeCalled = true;
      }
    }

    await assert.rejects(
      () =>
        flashEsp32S3(
          {},
          'factory',
          { mergedBin: makeValidMergedBin() },
          { esptoolLoader: async () => ({ ESPLoader: MockWrongChipLoader, Transport: MockTransport }) }
        ),
      /Unsupported chip detected.*ESP32-C3/i
    );
    assert.equal(writeCalled, false);
  });

  it('verifyOnChipPartitionTable rejects stock/missing dual-OTA layout', () => {
    assert.equal(verifyOnChipPartitionTable(makeValidPartitionTable()), true);
    const badPt = new Uint8Array(0x1000).fill(0xff);
    writePartitionEntry(badPt, 0, 0x01, 0x02, 0x9000, 0x6000, 'nvs');
    assert.throws(() => verifyOnChipPartitionTable(badPt), /dual-OTA layout/i);
  });

  it('flashEsp32S3 uses Transport(port, false) and RTC WDT writeReg reset (treating final USB disconnect as clean reset)', async () => {
    let capturedTracing = null;
    const regWrites = [];

    class MockTransport {
      constructor(port, tracing) {
        this.port = port;
        capturedTracing = tracing;
      }
      async disconnect() {}
    }

    class MockESPLoader {
      constructor() {
        this.chip = {
          CHIP_NAME: 'ESP32-S3',
          async readMac() {
            return '11:22:33:44:55:66';
          },
        };
      }
      async main() {
        return 'ESP32-S3';
      }
      async writeFlash() {}
      async writeReg(addr, val) {
        regWrites.push([addr, val]);
        if (addr === 0x60008098) {
          throw new Error('The device has been lost.');
        }
      }
    }

    const res = await flashEsp32S3(
      {},
      'factory',
      { mergedBin: makeValidMergedBin() },
      { esptoolLoader: async () => ({ ESPLoader: MockESPLoader, Transport: MockTransport }) }
    );

    assert.equal(capturedTracing, false);
    assert.equal(res.mac12, '112233445566');
    assert.equal(res.needsManualReplug, false);
    assert.deepEqual(regWrites, [
      [0x6000812c, 0],
      [0x600080b0, 0x50d83aa1],
      [0x6000809c, 2000],
      [0x60008098, 0xc0001800],
    ]);
  });

  it('flashEsp32S3 keeps needsManualReplug=false when final RTC WDT writeReg returns cleanly (SLIP ACK before WDT fire)', async () => {
    const regWrites = [];

    class MockTransport {
      async disconnect() {}
    }

    class MockESPLoaderCleanAck {
      constructor() {
        this.chip = {
          CHIP_NAME: 'ESP32-S3',
          async readMac() {
            return '11:22:33:44:55:66';
          },
        };
      }
      async main() {
        return 'ESP32-S3';
      }
      async writeFlash() {}
      async writeReg(addr, val) {
        regWrites.push([addr, val]);
      }
    }

    const res = await flashEsp32S3(
      {},
      'factory',
      { mergedBin: makeValidMergedBin() },
      { esptoolLoader: async () => ({ ESPLoader: MockESPLoaderCleanAck, Transport: MockTransport }) }
    );

    assert.equal(res.needsManualReplug, false);
    assert.deepEqual(regWrites, [
      [0x6000812c, 0],
      [0x600080b0, 0x50d83aa1],
      [0x6000809c, 2000],
      [0x60008098, 0xc0001800],
    ]);
  });

  it('flashEsp32S3 sets needsManualReplug=true when writeReg is absent or fails before triggering reset', async () => {
    let hardResetCalled = false;

    class MockTransport {
      async disconnect() {}
    }

    class MockESPLoaderNoWriteReg {
      constructor() {
        this.chip = {
          CHIP_NAME: 'ESP32-S3',
          async readMac() {
            return 'aa:bb:cc:dd:ee:ff';
          },
        };
      }
      async main() {
        return 'ESP32-S3';
      }
      async writeFlash() {}
      async hardReset() {
        hardResetCalled = true;
      }
    }

    const resNoWriteReg = await flashEsp32S3(
      {},
      'factory',
      { mergedBin: makeValidMergedBin() },
      { esptoolLoader: async () => ({ ESPLoader: MockESPLoaderNoWriteReg, Transport: MockTransport }) }
    );
    assert.equal(resNoWriteReg.needsManualReplug, true);
    assert.equal(hardResetCalled, false);

    class MockESPLoaderWriteRegFailsEarly {
      constructor() {
        this.chip = {
          CHIP_NAME: 'ESP32-S3',
          async readMac() {
            return 'aa:bb:cc:dd:ee:ff';
          },
        };
      }
      async main() {
        return 'ESP32-S3';
      }
      async writeFlash() {}
      async writeReg() {
        throw new Error('Timeout writing register');
      }
    }

    const resEarlyFail = await flashEsp32S3(
      {},
      'factory',
      { mergedBin: makeValidMergedBin() },
      { esptoolLoader: async () => ({ ESPLoader: MockESPLoaderWriteRegFailsEarly, Transport: MockTransport }) }
    );
    assert.equal(resEarlyFail.needsManualReplug, true);
  });

  it('ESPTOOL_CDN_URL points to same-origin vendored esptool-js@0.7.1 bundle', () => {
    assert.equal(ESPTOOL_CDN_URL, './vendor/esptool-js-0.7.1.bundle.js');
    assert.equal(/^https?:\/\//i.test(ESPTOOL_CDN_URL), false);
  });

  it('flashEsp32S3 completes cleanly when transport.disconnect() hangs forever (esptool-js@0.7.1 waitForUnlock regression)', async () => {
    let readerCancelled = false;
    let readerReleased = false;
    let portClosed = false;

    const fakePort = {
      readable: {},
      writable: {},
      async close() {
        portClosed = true;
      },
    };

    class HangingDisconnectTransport {
      constructor(port) {
        this.port = port;
        this.reader = {
          async cancel() {
            readerCancelled = true;
          },
          releaseLock() {
            readerReleased = true;
          },
        };
      }
      disconnect() {
        // Simulate esptool-js@0.7.1 waitForUnlock(400) infinite loop on lost USB-OTG device
        return new Promise(() => {});
      }
    }

    class MockESPLoader {
      constructor() {
        this.chip = {
          CHIP_NAME: 'ESP32-S3',
          async readMac() {
            return 'aa:bb:cc:11:22:33';
          },
        };
      }
      async main() {
        return 'ESP32-S3';
      }
      async writeFlash() {}
      async writeReg(addr) {
        if (addr === 0x60008098) {
          throw new Error('The device has been lost.');
        }
      }
    }

    const startMs = Date.now();
    const res = await flashEsp32S3(
      fakePort,
      'factory',
      { mergedBin: makeValidMergedBin() },
      { esptoolLoader: async () => ({ ESPLoader: MockESPLoader, Transport: HangingDisconnectTransport }) }
    );
    const elapsedMs = Date.now() - startMs;

    assert.equal(res.mac12, 'AABBCC112233');
    assert.equal(res.needsManualReplug, false);
    assert.ok(elapsedMs >= 1900 && elapsedMs < 4000, `Expected bounded ~2s disconnect timeout, took ${elapsedMs}ms`);
    assert.equal(readerCancelled, true);
    assert.equal(readerReleased, true);
    assert.equal(portClosed, true);
  });

  it('flashEsp32S3 enforces main("no_reset"), 115200 baudrate (no changeBaud race), and exact RFC 1321 MD5 per segment', async () => {
    const mergedBin = makeValidMergedBin();
    const otaDataBin = makeValidOtaData();
    const appBin = makeValidAppBin(8192);

    for (const [mode, images] of [
      ['factory', { mergedBin }],
      ['upgrade', { otaDataBin, appBin }],
    ]) {
      let capturedOpts = null;
      let capturedMainMode = null;
      let changeBaudCalled = false;
      const computedMd5s = [];

      class MockTransport {
        async disconnect() {}
      }

      class MockESPLoader {
        constructor(opts) {
          capturedOpts = opts;
          this.chip = {
            CHIP_NAME: 'ESP32-S3',
            async readMac() {
              return 'aa:bb:cc:dd:ee:ff';
            },
          };
        }
        async main(resetMode) {
          capturedMainMode = resetMode;
          return 'ESP32-S3';
        }
        async changeBaud() {
          changeBaudCalled = true;
        }
        async readFlash() {
          return makeValidPartitionTable();
        }
        async writeFlash(opts) {
          assert.equal(typeof opts.calculateMD5Hash, 'function');
          for (const seg of opts.fileArray) {
            const actual = opts.calculateMD5Hash(seg.data);
            const expected = crypto.createHash('md5').update(seg.data).digest('hex');
            assert.equal(actual, expected, `MD5 mismatch for ${mode} segment at 0x${seg.address.toString(16)}`);
            computedMd5s.push(actual);
          }
        }
        async writeReg() {}
      }

      await flashEsp32S3({}, mode, images, {
        esptoolLoader: async () => ({ ESPLoader: MockESPLoader, Transport: MockTransport }),
      });

      assert.equal(capturedOpts.baudrate, 115200);
      assert.equal(capturedOpts.romBaudrate, 115200);
      assert.equal(capturedMainMode, 'no_reset');
      assert.equal(changeBaudCalled, false);
      assert.equal(computedMd5s.length, mode === 'factory' ? 1 : 2);
    }
  });

  it('verifyOnChipPartitionTable and flashEsp32S3("upgrade") reject Stock partition table (factory at 0x10000) before writeFlash', async () => {
    const stockPt = new Uint8Array(0x1000).fill(0xff);
    writePartitionEntry(stockPt, 0, 0x01, 0x02, 0x9000, 0x6000, 'nvs');
    writePartitionEntry(stockPt, 32, 0x01, 0x01, 0xf000, 0x1000, 'phy_init');
    writePartitionEntry(stockPt, 64, 0x00, 0x00, 0x10000, 0x100000, 'factory');

    assert.throws(() => verifyOnChipPartitionTable(stockPt), /dual-OTA layout/i);

    let writeCalled = false;
    class MockTransport {
      async disconnect() {}
    }
    class MockStockPtLoader {
      constructor() {
        this.chip = {
          CHIP_NAME: 'ESP32-S3',
          async readMac() {
            return 'aa:bb:cc:dd:ee:ff';
          },
        };
      }
      async main() {
        return 'ESP32-S3';
      }
      async readFlash(addr, size) {
        assert.equal(addr, 0x8000);
        assert.equal(size, 0x1000);
        return stockPt;
      }
      async writeFlash() {
        writeCalled = true;
      }
    }

    await assert.rejects(
      () =>
        flashEsp32S3(
          {},
          'upgrade',
          { otaDataBin: makeValidOtaData(), appBin: makeValidAppBin(4096) },
          { esptoolLoader: async () => ({ ESPLoader: MockStockPtLoader, Transport: MockTransport }) }
        ),
      /dual-OTA layout/i
    );
    assert.equal(writeCalled, false, 'writeFlash must NEVER be called when on-chip partition table is Stock');
  });
});
