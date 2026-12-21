// SPDX-License-Identifier: MIT OR Apache-2.0
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

import { createFlasherApp } from '../js/app.js';
import * as realProtocol from '../js/zbt2_protocol.js';
import * as realXmodem from '../js/xmodem.js';
import * as realEsp32 from '../js/esp32_flasher.js';

const INDEX_HTML_PATH = new URL('../index.html', import.meta.url);
const APP_JS_PATH = new URL('../js/app.js', import.meta.url);

const INDEX_HTML = fs.readFileSync(INDEX_HTML_PATH, 'utf8');
const APP_JS_SRC = fs.readFileSync(APP_JS_PATH, 'utf8');

const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: false });
const noopSleep = async () => {};

// ---------------------------------------------------------------------------
// Lightweight real-HTML-backed mock Document & Element
// ---------------------------------------------------------------------------
class MockClassList {
  constructor(initial = '') {
    this._set = new Set(String(initial).split(/\s+/).filter(Boolean));
  }
  add(...tokens) {
    for (const t of tokens) {
      if (t) this._set.add(t);
    }
  }
  remove(...tokens) {
    for (const t of tokens) {
      this._set.delete(t);
    }
  }
  toggle(token, force) {
    if (force === undefined) {
      if (this._set.has(token)) {
        this._set.delete(token);
        return false;
      }
      this._set.add(token);
      return true;
    }
    if (force) {
      this._set.add(token);
      return true;
    }
    this._set.delete(token);
    return false;
  }
  contains(token) {
    return this._set.has(token);
  }
  toString() {
    return Array.from(this._set).join(' ');
  }
}

class MockElement {
  constructor(tagName, attrs = {}, innerHtml = '', ownerDoc = null) {
    this.tagName = tagName.toUpperCase();
    this._attrs = new Map();
    for (const [k, v] of Object.entries(attrs)) {
      this._attrs.set(k.toLowerCase(), v);
    }
    this.ownerDocument = ownerDoc;
    this.id = this._attrs.get('id') || '';
    this.type = this._attrs.get('type') || '';
    this.name = this._attrs.get('name') || '';
    this.value = this._attrs.get('value') || '';
    this.href = this._attrs.get('href') || '';
    this.hidden = this._attrs.has('hidden');
    this.disabled = this._attrs.has('disabled');
    this.open = this._attrs.has('open');
    this._checked = this._attrs.has('checked');
    this.classList = new MockClassList(this._attrs.get('class') || '');
    this.innerHTML = innerHtml;
    this.textContent = innerHtml.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
    this.files = [];
    this.scrollTop = 0;
    this.scrollHeight = 0;
    this.onclick = null;
    this._listeners = new Map();
    this._style = {};
    this._styleWatchers = [];
    this.style = new Proxy(this._style, {
      set: (target, prop, val) => {
        target[prop] = val;
        for (const fn of this._styleWatchers) {
          fn(prop, val);
        }
        return true;
      },
    });
  }

  get className() {
    return this.classList.toString();
  }

  set className(val) {
    this.classList = new MockClassList(val);
  }

  get checked() {
    return this._checked;
  }

  set checked(val) {
    const boolVal = Boolean(val);
    this._checked = boolVal;
    if (boolVal && this.tagName === 'INPUT' && this.type === 'radio' && this.name && this.ownerDocument) {
      for (const el of this.ownerDocument._allElements) {
        if (el !== this && el.tagName === 'INPUT' && el.type === 'radio' && el.name === this.name) {
          el._checked = false;
        }
      }
    }
  }

  getAttribute(name) {
    const key = String(name).toLowerCase();
    return this._attrs.has(key) ? this._attrs.get(key) : null;
  }

  setAttribute(name, value) {
    const key = String(name).toLowerCase();
    this._attrs.set(key, String(value));
  }

  removeAttribute(name) {
    const key = String(name).toLowerCase();
    this._attrs.delete(key);
  }

  focus() {
    if (this.ownerDocument) {
      this.ownerDocument.activeElement = this;
    }
  }

  addEventListener(type, fn) {
    if (!this._listeners.has(type)) {
      this._listeners.set(type, []);
    }
    this._listeners.get(type).push(fn);
  }

  dispatchEvent(event) {
    const evt = typeof event === 'string' ? { type: event, target: this } : { target: this, ...event };
    const results = [];
    if (evt.type === 'click' && typeof this.onclick === 'function') {
      results.push(this.onclick(evt));
    }
    const list = this._listeners.get(evt.type) || [];
    for (const fn of list) {
      results.push(fn(evt));
    }
    return Promise.all(results);
  }

  select() {}
  remove() {}
}

function parseAttributes(attrString) {
  const attrs = {};
  const re = /([a-zA-Z0-9_-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?/g;
  let m;
  while ((m = re.exec(attrString)) !== null) {
    const key = m[1];
    const val = m[2] ?? m[3] ?? m[4] ?? '';
    attrs[key] = val;
  }
  return attrs;
}

function extractInnerHtml(html, tagName, openTagEnd) {
  const voidTags = new Set(['input', 'meta', 'link', 'br', 'hr', 'img']);
  if (voidTags.has(tagName.toLowerCase())) {
    return '';
  }
  const tagRe = new RegExp(`<(\\/?)${tagName}\\b[^>]*>`, 'gi');
  tagRe.lastIndex = openTagEnd;
  let depth = 1;
  let m;
  while ((m = tagRe.exec(html)) !== null) {
    if (m[1] === '/') {
      depth -= 1;
      if (depth === 0) {
        return html.slice(openTagEnd, m.index);
      }
    } else {
      depth += 1;
    }
  }
  return '';
}

function createDocumentFromHtml(html) {
  const byId = new Map();
  const allElements = [];
  const titleMatch = /<title>([\s\S]*?)<\/title>/i.exec(html);

  const doc = {
    _allElements: allElements,
    title: titleMatch ? titleMatch[1].trim() : '',
    activeElement: null,
    body: {
      appendChild() {},
    },
    createElement(tag) {
      return new MockElement(tag, {}, '', doc);
    },
    getElementById(id) {
      return byId.get(id) || null;
    },
    querySelectorAll(selector) {
      if (selector.startsWith('#')) {
        const found = byId.get(selector.slice(1));
        return found ? [found] : [];
      }
      if (selector.startsWith('.')) {
        const cls = selector.slice(1);
        return allElements.filter((el) => el.classList.contains(cls));
      }
      const attrMatch = /^\[([a-zA-Z0-9_-]+)(?:="([^"]*)")?\]$/.exec(selector);
      if (attrMatch) {
        const [, attrName, attrVal] = attrMatch;
        return allElements.filter((el) => {
          const v = el.getAttribute(attrName);
          if (v === null) return false;
          return attrVal === undefined ? true : v === attrVal;
        });
      }
      return [];
    },
    querySelector(selector) {
      return this.querySelectorAll(selector)[0] || null;
    },
  };

  const openTagRe = /<([a-zA-Z][a-zA-Z0-9-]*)\b([^>]*)>/g;
  let match;
  while ((match = openTagRe.exec(html)) !== null) {
    const tag = match[1];
    const attrStr = match[2];
    const attrs = parseAttributes(attrStr);
    const interesting =
      'id' in attrs ||
      'data-step-indicator' in attrs ||
      'data-copy-text' in attrs ||
      tag.toLowerCase() === 'input';
    if (!interesting) {
      continue;
    }
    const innerHtml = extractInnerHtml(html, tag, match.index + match[0].length);
    const el = new MockElement(tag, attrs, innerHtml, doc);
    allElements.push(el);
    if (el.id) {
      byId.set(el.id, el);
    }
  }

  return doc;
}

async function clickEl(el) {
  assert.ok(el, 'Expected element to exist before clicking');
  assert.equal(el.disabled, false, `Expected #${el.id} to be enabled before clicking`);
  return await el.dispatchEvent('click');
}

async function advancePrepareToConnect(doc) {
  assert.equal(doc.getElementById('step-1').hidden, false);
  await clickEl(doc.getElementById('btn-prepare-continue'));
  assert.equal(doc.getElementById('step-1').hidden, true);
  assert.equal(doc.getElementById('step-2').hidden, false);
}

async function selectRadio(el) {
  assert.ok(el, 'Expected radio element to exist');
  el.checked = true;
  return await el.dispatchEvent('change');
}

async function attachLocalFile(inputEl, name, bytes) {
  assert.ok(inputEl, 'Expected file input element to exist');
  inputEl.files = [
    {
      name,
      async arrayBuffer() {
        return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
      },
    },
  ];
  return await inputEl.dispatchEvent('change');
}

// ---------------------------------------------------------------------------
// In-memory ZBT-2 + Gecko Bootloader SerialPort simulator
// ---------------------------------------------------------------------------
class SimulatedZbt2Port {
  /**
   * @param {{ kind: 'stock' | 'open-multipan' | 'wrong_port' | 'unknown', version?: string, variant?: string | null, canAtGblBlock?: number | null }} opts
   */
  constructor({ kind = 'stock', version = null, variant = 'ncp', canAtGblBlock = null } = {}) {
    this.kind = kind;
    this.canAtGblBlock = canAtGblBlock;
    this.infoResponse =
      kind === 'open-multipan'
        ? `USB2UART bridge\r\nversion ${version || '0.2.4-open-multipan'}\r\n`
        : kind === 'stock'
          ? `USB2UART bridge\r\nversion ${version || '1.2.3'}\r\n`
          : kind === 'unknown'
            ? 'Custom bridge banner\r\n'
            : '';
    this.statsResponse =
      kind === 'open-multipan'
        ? `usb_tx_drops=0,0 uart_tx_drops=0 uart_rx_ovf=0 nvs_writes=17 min_free_heap=148224 reset_reason=1${variant ? ` variant=${variant}` : ''}\r\n`
        : '';

    this.isOpen = false;
    this.baudHistory = [];
    this.cmdWrites = [];
    this.totalWrites = 0;
    this.bzSent = false;
    this.beSent = false;
    this.mg24Booted = false;
    this.receivedGblBlocks = [];
    this.receivedGblSeqs = [];

    this._mode = 'bridge'; // bridge | cmd | mg24_pending | mg24_bootloader | esp_download
    this._magicIdx = 0;
    this._gblState = 'idle'; // idle | menu | upload | post_upload | booted
    this._expectedSeq = 1;
    this._rxQueue = [];
    this._pendingReadResolve = null;
    this.readable = null;
    this.writable = null;
  }

  _pushRx(bytes) {
    const chunk = bytes instanceof Uint8Array ? bytes : Uint8Array.from(bytes);
    if (this._pendingReadResolve) {
      const resolve = this._pendingReadResolve;
      this._pendingReadResolve = null;
      resolve({ value: chunk, done: false });
      return;
    }
    this._rxQueue.push(chunk);
  }

  _handleCmdWrite(bytes) {
    const text = dec.decode(bytes);
    this.cmdWrites.push(text);
    if (text === 'i') {
      if (this.infoResponse) this._pushRx(enc.encode(this.infoResponse));
    } else if (text === 's') {
      if (this.statsResponse) this._pushRx(enc.encode(this.statsResponse));
    } else if (text === 'x') {
      this._mode = 'bridge';
    } else if (text === 'bz') {
      this.bzSent = true;
      this._mode = 'mg24_pending';
      this._gblState = 'idle';
    } else if (text === 'be') {
      this.beSent = true;
      this._mode = 'esp_download';
    }
  }

  _handleMg24BootloaderWrite(data) {
    if (this._gblState === 'idle') {
      if (data.length >= 1 && (data[0] === 0x0d || data[0] === 0x0a)) {
        this._gblState = 'menu';
        this._pushRx(enc.encode('\r\nGecko Bootloader v2.04.03\r\n1. upload gbl\r\n2. run\r\nBL > '));
      }
      return;
    }

    if (this._gblState === 'menu') {
      if (data.length === 1 && data[0] === 0x31) {
        this._gblState = 'upload';
        this._expectedSeq = 1;
        this._pushRx(enc.encode('\r\nbegin upload\r\n'));
        this._pushRx(Uint8Array.of(realXmodem.CRC_REQ));
      }
      return;
    }

    if (this._gblState === 'upload') {
      if (data.length === 1 && data[0] === realXmodem.EOT) {
        this._gblState = 'post_upload';
        this._pushRx(Uint8Array.of(realXmodem.ACK));
        this._pushRx(enc.encode('\r\nSerial upload complete\r\nGecko Bootloader v2.04.03\r\nBL > '));
        return;
      }

      assert.equal(data.length, realXmodem.PACKET_SIZE, 'XMODEM packet must be 133 bytes');
      assert.equal(data[0], realXmodem.SOH, 'XMODEM packet must start with SOH');
      const seq = data[1];
      const comp = data[2];
      assert.equal((seq + comp) & 0xff, 0xff, 'Complement byte must equal 0xFF - seq');
      assert.equal(seq, this._expectedSeq, `Expected seq ${this._expectedSeq}, got ${seq}`);

      const payload = data.subarray(3, 3 + realXmodem.BLOCK_SIZE);
      const expectedCrc = realXmodem.crc16Xmodem(payload);
      const wireCrc = (data[131] << 8) | data[132];
      assert.equal(wireCrc, expectedCrc, 'XMODEM wire CRC-16 must match payload');

      if (this.canAtGblBlock !== null && this.receivedGblBlocks.length + 1 === this.canAtGblBlock) {
        this._pushRx(Uint8Array.of(realXmodem.CAN));
        return;
      }

      this.receivedGblSeqs.push(seq);
      this.receivedGblBlocks.push(new Uint8Array(payload));
      this._expectedSeq = (this._expectedSeq + 1) & 0xff;
      this._pushRx(Uint8Array.of(realXmodem.ACK));
      return;
    }

    if (this._gblState === 'post_upload') {
      if (data.length === 1 && data[0] === 0x32) {
        this._gblState = 'booted';
        this.mg24Booted = true;
        this._mode = 'bridge';
      }
    }
  }

  async open({ baudRate }) {
    this.isOpen = true;
    this.baudHistory.push(baudRate);
    this._rxQueue = [];

    if (this._mode === 'mg24_pending' && baudRate === realProtocol.MG24_BOOTLOADER_BAUD) {
      this._mode = 'mg24_bootloader';
      this._gblState = 'idle';
      this._magicIdx = 0;
    } else if (baudRate === realProtocol.MAGIC_BAUDS[this._magicIdx]) {
      this._magicIdx += 1;
      if (this._magicIdx === realProtocol.MAGIC_BAUDS.length) {
        this._mode = 'cmd';
        this._magicIdx = 0;
        if (this.infoResponse || this.statsResponse) {
          this._pushRx(enc.encode('cmd> '));
        }
      }
    } else {
      this._magicIdx = baudRate === realProtocol.MAGIC_BAUDS[0] ? 1 : 0;
    }

    const self = this;
    this.readable = {
      getReader() {
        return {
          async read() {
            if (self._rxQueue.length > 0) {
              return { value: self._rxQueue.shift(), done: false };
            }
            return new Promise((resolve) => {
              self._pendingReadResolve = resolve;
            });
          },
          async cancel() {
            if (self._pendingReadResolve) {
              const r = self._pendingReadResolve;
              self._pendingReadResolve = null;
              r({ value: undefined, done: true });
            }
          },
          releaseLock() {},
        };
      },
    };
    this.writable = {
      getWriter() {
        return {
          async write(bytes) {
            const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
            self.totalWrites += 1;
            if (self._mode === 'cmd') {
              self._handleCmdWrite(u8);
            } else if (self._mode === 'mg24_bootloader') {
              self._handleMg24BootloaderWrite(u8);
            }
          },
          releaseLock() {},
        };
      },
    };
  }

  async close() {
    this.isOpen = false;
    if (this._pendingReadResolve) {
      const r = this._pendingReadResolve;
      this._pendingReadResolve = null;
      r({ value: undefined, done: true });
    }
    this.readable = null;
    this.writable = null;
  }
}

class SimulatedDownloadPort {
  constructor() {
    this.closed = false;
  }
  getInfo() {
    return { usbVendorId: 0x303a, usbProductId: 0x0009 };
  }
  async close() {
    this.closed = true;
  }
}

// ---------------------------------------------------------------------------
// Synthetic firmware bundle + SHA-256 manifest + mock fetchImpl
// ---------------------------------------------------------------------------
function makePatternBytes(length, seed) {
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i += 1) {
    out[i] = (i * 31 + seed) & 0xff;
  }
  return out;
}

function makeValidGblBytes(length, seed = 0x11) {
  const out = makePatternBytes(length, seed);
  out[0] = 0xeb;
  out[1] = 0x17;
  out[2] = 0xa6;
  out[3] = 0x03;
  return out;
}

function makeValidOtaDataBytes() {
  return new Uint8Array(8192).fill(0xff);
}

function makeValidAppBytes(length = 65536, seed = 0x44) {
  const out = makePatternBytes(length, seed);
  out[0] = 0xe9;
  out[12] = 0x09;
  out[13] = 0x00;
  out[0x20] = 0x32;
  out[0x21] = 0x54;
  out[0x22] = 0xcd;
  out[0x23] = 0xab;
  return out;
}

function makeValidMergedBytes(length = 0x30200, seed = 0x22) {
  const out = makePatternBytes(length, seed);
  // Bootloader at 0x0 (ESP32-S3, NOT app desc magic at 0x20)
  out[0] = 0xe9;
  out[12] = 0x09;
  out[13] = 0x00;
  out[0x20] = 0x00;
  // Partition table magic at 0x8000
  out[0x8000] = 0xaa;
  out[0x8001] = 0x50;
  // App header at 0x30000
  out[0x30000] = 0xe9;
  out[0x30000 + 12] = 0x09;
  out[0x30000 + 13] = 0x00;
  out[0x30000 + 0x20] = 0x32;
  out[0x30000 + 0x21] = 0x54;
  out[0x30000 + 0x22] = 0xcd;
  out[0x30000 + 0x23] = 0xab;
  return out;
}

async function createMockFirmwareFixture({ corruptAsset = null, manifestStatus = 200 } = {}) {
  const gblBytes = makeValidGblBytes(4 * realXmodem.BLOCK_SIZE + 29, 0x11); // 5 XMODEM blocks
  const mergedBytes = makeValidMergedBytes(0x30200, 0x22);
  const otaDataBytes = makeValidOtaDataBytes();
  const appBytes = makeValidAppBytes(65536, 0x44);

  const [gblSha, mergedSha, otaSha, appSha] = await Promise.all([
    realProtocol.sha256Hex(gblBytes),
    realProtocol.sha256Hex(mergedBytes),
    realProtocol.sha256Hex(otaDataBytes),
    realProtocol.sha256Hex(appBytes),
  ]);

  const manifest = {
    available: true,
    version: 'v0.2.4',
    repository: 'gregoreesmaa/open-multipan',
    files: {
      'open_multipan_zbt2.gbl': {
        path: 'firmware/latest/open_multipan_zbt2.gbl',
        sha256: gblSha,
        size: gblBytes.length,
      },
      'zbt2_multipan_bridge_ncp_merged.bin': {
        path: 'firmware/latest/zbt2_multipan_bridge_ncp_merged.bin',
        sha256: mergedSha,
        size: mergedBytes.length,
      },
      'zbt2_multipan_bridge_ncp_ota_data_initial.bin': {
        path: 'firmware/latest/zbt2_multipan_bridge_ncp_ota_data_initial.bin',
        sha256: otaSha,
        size: otaDataBytes.length,
      },
      'zbt2_multipan_bridge_ncp.bin': {
        path: 'firmware/latest/zbt2_multipan_bridge_ncp.bin',
        sha256: appSha,
        size: appBytes.length,
      },
    },
  };

  const assets = new Map([
    ['./firmware/latest/open_multipan_zbt2.gbl', gblBytes],
    ['./firmware/latest/zbt2_multipan_bridge_ncp_merged.bin', mergedBytes],
    ['./firmware/latest/zbt2_multipan_bridge_ncp_ota_data_initial.bin', otaDataBytes],
    ['./firmware/latest/zbt2_multipan_bridge_ncp.bin', appBytes],
  ]);

  async function fetchImpl(url) {
    if (url === './firmware/latest/manifest.json') {
      if (manifestStatus !== 200) {
        return { ok: false, status: manifestStatus };
      }
      return {
        ok: true,
        status: 200,
        async json() {
          return manifest;
        },
      };
    }

    if (assets.has(url)) {
      const original = assets.get(url);
      let served = new Uint8Array(original);
      if (corruptAsset && url.endsWith(corruptAsset)) {
        served[Math.floor(served.length / 2)] ^= 0xff;
      }
      return {
        ok: true,
        status: 200,
        async arrayBuffer() {
          return served.buffer.slice(served.byteOffset, served.byteOffset + served.byteLength);
        },
      };
    }

    return { ok: false, status: 404 };
  }

  return {
    manifest,
    gblBytes,
    mergedBytes,
    otaDataBytes,
    appBytes,
    fetchImpl,
  };
}

// ---------------------------------------------------------------------------
// Mock esptool-js loader factory (injected into REAL esp32_flasher.js)
// ---------------------------------------------------------------------------
function createMockEsptool({
  mac = 'aa:bb:cc:dd:ee:ff',
  resetMode = 'writeReg', // 'writeReg' | 'none'
  compressedProgressSteps = null,
} = {}) {
  const recorded = {
    transportTracing: null,
    disconnected: false,
    writeFlashCalls: [],
    regWrites: [],
    hardResetCalled: false,
  };

  class MockTransport {
    constructor(port, tracing) {
      this.port = port;
      recorded.transportTracing = tracing;
    }
    async disconnect() {
      recorded.disconnected = true;
    }
  }

  class MockESPLoader {
    constructor(opts) {
      this.opts = opts;
      this.chip = {
        CHIP_NAME: 'ESP32-S3',
        async readMac() {
          return mac;
        },
      };
      if (resetMode === 'writeReg' || resetMode === 'writeRegNoDisconnect') {
        this.writeReg = async (addr, val) => {
          recorded.regWrites.push([addr, val]);
          // Final RTC WDT trigger drops USB-OTG immediately on real ESP32-S3 hardware
          if (resetMode === 'writeReg' && addr === 0x60008098) {
            throw new Error('The device has been lost.');
          }
        };
      }
    }

    async main() {
      return 'ESP32-S3';
    }

    async writeFlash(opts) {
      recorded.writeFlashCalls.push({
        flashMode: opts.flashMode,
        flashSize: opts.flashSize,
        flashFreq: opts.flashFreq,
        eraseAll: opts.eraseAll,
        compress: opts.compress,
        segments: opts.fileArray.map((seg) => ({
          address: seg.address,
          length: seg.data.length,
        })),
      });

      if (typeof opts.reportProgress === 'function') {
        for (let i = 0; i < opts.fileArray.length; i += 1) {
          const custom = compressedProgressSteps?.[i];
          if (custom) {
            for (const [written, total] of custom) {
              opts.reportProgress(i, written, total);
            }
          } else {
            const compressedTotal = Math.max(1, Math.floor(opts.fileArray[i].data.length * 0.6));
            opts.reportProgress(i, Math.floor(compressedTotal / 2), compressedTotal);
            opts.reportProgress(i, compressedTotal, compressedTotal);
          }
        }
      }
    }

    async hardReset() {
      recorded.hardResetCalled = true;
    }
  }

  return {
    recorded,
    loader: async () => ({ ESPLoader: MockESPLoader, Transport: MockTransport }),
  };
}

// ---------------------------------------------------------------------------
// Harness builder wiring REAL app.js + protocol + xmodem + esp32_flasher
// ---------------------------------------------------------------------------
function createHarness({
  hasWebSerial = true,
  requestPortQueue = [],
  fetchImpl = null,
  esptool = null,
} = {}) {
  const doc = createDocumentFromHtml(INDEX_HTML);
  const requestPortFilters = [];

  const serialListeners = new Map();
  const winListeners = new Map();

  const nav = hasWebSerial
    ? {
        serial: {
          async requestPort(opts) {
            requestPortFilters.push(opts);
            if (requestPortQueue.length === 0) {
              throw new Error('Unexpected requestPort() call with empty queue');
            }
            const next = requestPortQueue.shift();
            if (next instanceof Error) {
              throw next;
            }
            return next;
          },
          addEventListener(type, fn) {
            if (!serialListeners.has(type)) serialListeners.set(type, []);
            serialListeners.get(type).push(fn);
          },
          dispatchEvent(evt) {
            for (const fn of serialListeners.get(evt.type) || []) {
              fn(evt);
            }
          },
        },
        clipboard: {
          async writeText() {},
        },
      }
    : {};

  const win = {
    scrollTo() {},
    addEventListener(type, fn) {
      if (!winListeners.has(type)) winListeners.set(type, []);
      winListeners.get(type).push(fn);
    },
    dispatchEvent(evt) {
      for (const fn of winListeners.get(evt.type) || []) {
        fn(evt);
      }
    },
  };

  // Real zbt2_protocol.js with zero-delay timing options so full E2E runs fast
  const protocol = {
    ...realProtocol,
    probeZbt2Port: (port, opts = {}) =>
      realProtocol.probeZbt2Port(port, {
        stepDelayMs: 0,
        readTimeoutMs: 25,
        sleepFn: noopSleep,
        ...opts,
      }),
    enterMg24Bootloader: (port, opts = {}) =>
      realProtocol.enterMg24Bootloader(port, {
        stepDelayMs: 0,
        settleMs: 0,
        sleepFn: noopSleep,
        ...opts,
      }),
    enterEsp32DownloadMode: (port, opts = {}) =>
      realProtocol.enterEsp32DownloadMode(port, {
        stepDelayMs: 0,
        sleepFn: noopSleep,
        ...opts,
      }),
  };

  const espToolBundle = esptool || createMockEsptool();
  const esp32 = {
    ...realEsp32,
    flashEsp32S3: (port, mode, images, opts = {}) =>
      realEsp32.flashEsp32S3(port, mode, images, {
        ...opts,
        esptoolLoader: espToolBundle.loader,
      }),
  };

  const app = createFlasherApp({
    doc,
    nav,
    win,
    fetchImpl,
    protocol,
    xmodem: realXmodem,
    esp32,
    sleepFn: noopSleep,
  });

  return {
    doc,
    nav,
    win,
    app,
    requestPortFilters,
    espRecorded: espToolBundle.recorded,
  };
}

// ---------------------------------------------------------------------------
// End-to-End Test Suite
// ---------------------------------------------------------------------------
describe('Web Flasher E2E (real index.html + app.js + protocol + xmodem + esp32_flasher)', () => {
  it('T0: Real HTML DOM parity - every byId() in app.js and all step indicators exist in web/index.html', () => {
    const doc = createDocumentFromHtml(INDEX_HTML);
    const idRe = /byId\(['"]([^'"]+)['"]\)/g;
    const referencedIds = new Set();
    let m;
    while ((m = idRe.exec(APP_JS_SRC)) !== null) {
      referencedIds.add(m[1]);
    }
    assert.ok(referencedIds.size >= 40, `Expected >= 40 element IDs in app.js, found ${referencedIds.size}`);

    const missing = [];
    for (const id of referencedIds) {
      if (!doc.getElementById(id)) {
        missing.push(id);
      }
    }
    assert.deepEqual(missing, [], `IDs referenced by app.js missing from web/index.html: ${missing.join(', ')}`);

    const indicators = doc.querySelectorAll('[data-step-indicator]');
    assert.equal(indicators.length, 5, 'Expected 5 step indicators (1..5) in web/index.html');
    assert.deepEqual(
      indicators.map((el) => el.getAttribute('data-step-indicator')),
      ['1', '2', '3', '4', '5']
    );
  });

  it('T1: Unsupported browser (no navigator.serial) shows #browser-fallback and hides #wizard-steps and all steps', async () => {
    const fixture = await createMockFirmwareFixture();
    const { doc, app } = createHarness({
      hasWebSerial: false,
      fetchImpl: fixture.fetchImpl,
    });

    await app.init();

    assert.equal(doc.getElementById('browser-fallback').hidden, false);
    assert.equal(doc.getElementById('wizard-steps').hidden, true);
    for (let i = 1; i <= 5; i += 1) {
      assert.equal(doc.getElementById(`step-${i}`).hidden, true, `Expected #step-${i} to be hidden`);
    }
    const fallbackMatch = INDEX_HTML.match(/<section id="browser-fallback"[\s\S]*?<\/section>/);
    assert.ok(fallbackMatch, 'Expected #browser-fallback section in index.html');
    assert.match(fallbackMatch[0], /CHANNEL_ALIGNMENT\.md#which-one-should-i-move-which-is-easier/);
    assert.match(fallbackMatch[0], /BACKUP_AND_RESTORE\.md#step-1--take-a-full-home-assistant-backup-2-minutes/);
    assert.match(fallbackMatch[0], /scripts\/zbt2_flash\.py/);
    assert.match(fallbackMatch[0], /Upgrade \(keeps Zigbee devices\)/);
    assert.match(fallbackMatch[0], /REVERT_TO_STOCK\.md/);
    assert.match(fallbackMatch[0], /zbt2_flash\.py revert/);
  });

  it('T2: Happy path - Stock ZBT-2 full 2-phase install (MG24 XMODEM + ESP32 0x0 + RTC WDT reset + HA paths)', async () => {
    const fixture = await createMockFirmwareFixture();
    const runtimePort = new SimulatedZbt2Port({ kind: 'stock', version: '1.2.3' });
    const downloadPort = new SimulatedDownloadPort();
    const esptool = createMockEsptool({ mac: 'aa:bb:cc:dd:ee:ff', resetMode: 'writeReg' });

    const { doc, app, requestPortFilters, espRecorded } = createHarness({
      requestPortQueue: [runtimePort, downloadPort],
      fetchImpl: fixture.fetchImpl,
      esptool,
    });

    await app.init();
    assert.equal(doc.getElementById('release-meta').textContent, 'Release v0.2.4');
    assert.equal(doc.getElementById('step-1').hidden, false);

    // Step 1 -> Step 2: Prepare -> Connect
    await advancePrepareToConnect(doc);

    // Step 2 -> Step 3: Connect and probe Stock ZBT-2
    await clickEl(doc.getElementById('btn-connect'));

    assert.equal(requestPortFilters[0].filters.length, 2);
    assert.equal(requestPortFilters[0].filters[0].usbVendorId, 0x303a);
    assert.equal(requestPortFilters[0].filters[0].usbProductId, 0x831a);
    assert.equal(requestPortFilters[0].filters[1].usbVendorId, 0x303a);
    assert.equal(requestPortFilters[0].filters[1].usbProductId, 0x0009);
    assert.deepEqual(runtimePort.cmdWrites, ['i', 's', 'x']);
    assert.equal(doc.getElementById('step-2').hidden, true);
    assert.equal(doc.getElementById('step-3').hidden, false);
    assert.match(doc.getElementById('detected-line').textContent, /Stock Connect ZBT-2 \(1\.2\.3\)/);
    assert.equal(doc.getElementById('radio-factory').checked, true);
    assert.equal(doc.getElementById('radio-upgrade').disabled, true);
    assert.equal(doc.getElementById('upgrade-stock-note').hidden, false);
    assert.equal(doc.getElementById('install-wipe-guard').hidden, true);
    assert.equal(doc.getElementById('btn-start').disabled, false);

    // Step 3 -> Step 4: Start full install (SHA-256 -> MG24 XMODEM -> 'be' -> handoff)
    await clickEl(doc.getElementById('btn-start'));

    assert.equal(doc.getElementById('step-4').hidden, false);
    assert.equal(runtimePort.bzSent, true);
    assert.equal(runtimePort.mg24Booted, true);
    assert.equal(
      runtimePort.receivedGblBlocks.length,
      Math.ceil(fixture.gblBytes.length / realXmodem.BLOCK_SIZE)
    );
    assert.equal(
      runtimePort.baudHistory.includes(realProtocol.MULTIPAN_BAUD),
      false,
      '460800 baud must NEVER be opened during MG24 bootloader flow'
    );
    assert.equal(runtimePort.beSent, true);
    assert.equal(doc.getElementById('port-handoff-box').hidden, false);
    assert.equal(doc.getElementById('btn-select-download-port').disabled, false);
    assert.equal(doc.activeElement, doc.getElementById('btn-select-download-port'));
    assert.equal(doc.title, 'Flashing - Open-MultiPAN');

    // Step 4 -> Step 5: Select 303a:0009 download port -> Phase 2 ESP32-S3 flash
    await clickEl(doc.getElementById('btn-select-download-port'));

    assert.equal(requestPortFilters[1].filters[0].usbVendorId, 0x303a);
    assert.equal(requestPortFilters[1].filters[0].usbProductId, 0x0009);
    assert.equal(espRecorded.transportTracing, false);
    assert.equal(espRecorded.writeFlashCalls.length, 1);
    assert.deepEqual(espRecorded.writeFlashCalls[0].segments, [
      { address: 0x0, length: fixture.mergedBytes.length },
    ]);
    assert.equal(espRecorded.writeFlashCalls[0].flashMode, 'dio');
    assert.equal(espRecorded.writeFlashCalls[0].flashSize, '8MB');
    assert.equal(espRecorded.writeFlashCalls[0].flashFreq, '80m');
    assert.equal(espRecorded.writeFlashCalls[0].compress, true);
    assert.deepEqual(espRecorded.regWrites, [
      [0x6000812c, 0],
      [0x600080b0, 0x50d83aa1],
      [0x6000809c, 2000],
      [0x60008098, 0xc0001800],
    ]);

    // Step 5 verification
    assert.equal(doc.getElementById('step-5').hidden, false);
    assert.equal(doc.title, 'Done - Open-MultiPAN');
    assert.equal(doc.getElementById('done-replug-alert').hidden, true);
    assert.equal(doc.getElementById('done-ha-config').hidden, false);
    assert.equal(doc.getElementById('done-revert-panel').hidden, true);
    assert.equal(
      doc.getElementById('done-thread-path').textContent,
      '/dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_AABBCCDDEEFF-if00'
    );
    assert.equal(
      doc.getElementById('done-zigbee-path').textContent,
      '/dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_AABBCCDDEEFF-if02'
    );
    assert.match(doc.getElementById('snippet-otbr').textContent, /AABBCCDDEEFF-if00/);
    assert.match(doc.getElementById('snippet-otbr').textContent, /460800/);
    assert.match(doc.getElementById('snippet-otbr').textContent, /autoflash_firmware: false/);
    assert.match(doc.getElementById('snippet-zha').textContent, /AABBCCDDEEFF-if02/);
    assert.match(doc.getElementById('snippet-z2m').textContent, /AABBCCDDEEFF-if02/);
    assert.match(doc.getElementById('snippet-z2m').textContent, /adapter: zstack/);
    assert.equal(doc.getElementById('done-led-note').hidden, false);
    assert.match(doc.getElementById('done-led-note').textContent, /LED stays off/i);
  });

  it('T3: Happy path - Open-MultiPAN safe upgrade writes ONLY 0x29000 + 0x30000 (NVS protected)', async () => {
    const fixture = await createMockFirmwareFixture();
    const runtimePort = new SimulatedZbt2Port({ kind: 'open-multipan', version: '0.2.3-open-multipan' });
    const downloadPort = new SimulatedDownloadPort();
    const esptool = createMockEsptool({ mac: '11:22:33:44:55:66', resetMode: 'writeReg' });

    const { doc, app, espRecorded } = createHarness({
      requestPortQueue: [runtimePort, downloadPort],
      fetchImpl: fixture.fetchImpl,
      esptool,
    });

    await app.init();
    await advancePrepareToConnect(doc);
    await clickEl(doc.getElementById('btn-connect'));

    assert.equal(doc.getElementById('step-3').hidden, false);
    assert.equal(doc.getElementById('radio-upgrade').checked, true);
    assert.equal(doc.getElementById('radio-upgrade').disabled, false);
    assert.equal(doc.getElementById('upgrade-options').hidden, false);

    await clickEl(doc.getElementById('btn-start'));
    assert.equal(runtimePort.bzSent, true);
    assert.equal(runtimePort.mg24Booted, true);
    assert.equal(runtimePort.beSent, true);
    assert.equal(doc.getElementById('port-handoff-box').hidden, false);

    await clickEl(doc.getElementById('btn-select-download-port'));

    assert.equal(espRecorded.writeFlashCalls.length, 1);
    const segs = espRecorded.writeFlashCalls[0].segments;
    assert.deepEqual(segs, [
      { address: 0x29000, length: fixture.otaDataBytes.length },
      { address: 0x30000, length: fixture.appBytes.length },
    ]);
    for (const seg of segs) {
      assert.ok(
        seg.address >= 0x29000,
        `Safe upgrade must NEVER write below 0x29000 (saw 0x${seg.address.toString(16)})`
      );
    }
    assert.equal(doc.getElementById('step-5').hidden, false);
    assert.equal(doc.getElementById('done-replug-alert').hidden, true);
  });

  it('T4: Safe upgrade with Skip radio chip (#chk-skip-mg24) skips XMODEM and goes straight to be -> 0x29000+0x30000', async () => {
    const fixture = await createMockFirmwareFixture();
    const runtimePort = new SimulatedZbt2Port({ kind: 'open-multipan' });
    const downloadPort = new SimulatedDownloadPort();
    const esptool = createMockEsptool({ mac: 'aa:11:bb:22:cc:33', resetMode: 'writeReg' });

    const { doc, app, espRecorded } = createHarness({
      requestPortQueue: [runtimePort, downloadPort],
      fetchImpl: fixture.fetchImpl,
      esptool,
    });

    await app.init();
    await advancePrepareToConnect(doc);
    await clickEl(doc.getElementById('btn-connect'));

    doc.getElementById('chk-skip-mg24').checked = true;
    await clickEl(doc.getElementById('btn-start'));

    assert.equal(runtimePort.bzSent, false, 'bz must NOT be sent when MG24 is skipped');
    assert.equal(runtimePort.mg24Booted, false);
    assert.equal(runtimePort.receivedGblBlocks.length, 0);
    assert.equal(
      runtimePort.baudHistory.includes(realProtocol.MG24_BOOTLOADER_BAUD),
      false,
      '115200 must NOT be opened when MG24 is skipped'
    );
    assert.equal(runtimePort.beSent, true);
    assert.equal(doc.getElementById('port-handoff-box').hidden, false);

    await clickEl(doc.getElementById('btn-select-download-port'));

    assert.deepEqual(espRecorded.writeFlashCalls[0].segments, [
      { address: 0x29000, length: fixture.otaDataBytes.length },
      { address: 0x30000, length: fixture.appBytes.length },
    ]);
    assert.equal(doc.getElementById('step-5').hidden, false);
  });

  it('T5: Open-MultiPAN NVS-wipe interlock blocks factory install until #chk-confirm-wipe is checked', async () => {
    const fixture = await createMockFirmwareFixture();
    const runtimePort = new SimulatedZbt2Port({ kind: 'open-multipan' });
    const downloadPort = new SimulatedDownloadPort();
    const esptool = createMockEsptool({ mac: 'aa:bb:cc:dd:ee:ff', resetMode: 'writeReg' });

    const { doc, app, espRecorded } = createHarness({
      requestPortQueue: [runtimePort, downloadPort],
      fetchImpl: fixture.fetchImpl,
      esptool,
    });

    await app.init();
    await advancePrepareToConnect(doc);
    await clickEl(doc.getElementById('btn-connect'));

    await selectRadio(doc.getElementById('radio-factory'));
    assert.equal(doc.getElementById('install-wipe-guard').hidden, false);
    assert.equal(doc.getElementById('btn-start').disabled, true);

    // Even calling startFlashWorkflow('factory') directly must refuse to proceed
    const blocked = await app.startFlashWorkflow('factory');
    assert.equal(blocked, false);
    assert.equal(app.state.step, 3);
    assert.equal(runtimePort.bzSent, false);
    assert.equal(runtimePort.beSent, false);

    // Check confirmation box -> unlocks #btn-start and proceeds
    const chkWipe = doc.getElementById('chk-confirm-wipe');
    chkWipe.checked = true;
    await chkWipe.dispatchEvent('change');
    assert.equal(doc.getElementById('btn-start').disabled, false);

    await clickEl(doc.getElementById('btn-start'));
    assert.equal(runtimePort.bzSent, true);
    assert.equal(runtimePort.beSent, true);
    await clickEl(doc.getElementById('btn-select-download-port'));
    assert.deepEqual(espRecorded.writeFlashCalls[0].segments, [
      { address: 0x0, length: fixture.mergedBytes.length },
    ]);
    assert.equal(doc.getElementById('step-5').hidden, false);
  });

  it('T6: Wrong port (if02) shows warning, stays on Step 2 (Connect), closes port, and recovers on second Connect (if00)', async () => {
    const fixture = await createMockFirmwareFixture();
    const wrongPort = new SimulatedZbt2Port({ kind: 'wrong_port' });
    const goodPort = new SimulatedZbt2Port({ kind: 'open-multipan', version: '0.2.4-open-multipan' });

    const { doc, app } = createHarness({
      requestPortQueue: [wrongPort, goodPort],
      fetchImpl: fixture.fetchImpl,
    });

    await app.init();
    await advancePrepareToConnect(doc);
    await clickEl(doc.getElementById('btn-connect'));

    assert.equal(app.state.step, 2);
    assert.equal(doc.getElementById('step-2').hidden, false);
    assert.equal(doc.getElementById('step-3').hidden, true);
    assert.equal(doc.getElementById('probe-status').hidden, false);
    assert.match(doc.getElementById('probe-status').textContent, /if02/i);
    assert.match(doc.getElementById('probe-status').className, /is-warning/);
    assert.equal(wrongPort.isOpen, false, 'Wrong port must be cleanly closed');
    assert.equal(app.state.isBusy, false);
    assert.equal(doc.getElementById('btn-connect').disabled, false);

    // Retry with if00 -> succeeds into Step 3 (Choose)
    await clickEl(doc.getElementById('btn-connect'));
    assert.equal(app.state.step, 3);
    assert.equal(doc.getElementById('step-3').hidden, false);
    assert.equal(doc.getElementById('probe-status').hidden, true);
    assert.equal(doc.getElementById('radio-upgrade').checked, true);
  });

  it('T7: Tampered firmware (bad SHA-256) fails closed before sending bz or be (0 flash bytes written)', async () => {
    for (const corruptAsset of ['open_multipan_zbt2.gbl', 'zbt2_multipan_bridge_ncp_merged.bin']) {
      const fixture = await createMockFirmwareFixture({ corruptAsset });
      const runtimePort = new SimulatedZbt2Port({ kind: 'stock' });

      const { doc, app } = createHarness({
        requestPortQueue: [runtimePort],
        fetchImpl: fixture.fetchImpl,
      });

      await app.init();
      await advancePrepareToConnect(doc);
      await clickEl(doc.getElementById('btn-connect'));
      const writesAfterProbe = runtimePort.totalWrites;

      const ok = await app.startFlashWorkflow('factory');
      assert.equal(ok, false, `Expected SHA-256 failure for corrupted ${corruptAsset}`);
      assert.equal(runtimePort.bzSent, false, 'Must NOT send bz on SHA-256 mismatch');
      assert.equal(runtimePort.beSent, false, 'Must NOT send be on SHA-256 mismatch');
      assert.equal(
        runtimePort.totalWrites,
        writesAfterProbe,
        `Must write 0 serial flash bytes when ${corruptAsset} fails SHA-256`
      );
      assert.match(doc.getElementById('flash-status').textContent, /SHA-256 mismatch/i);
      assert.equal(doc.getElementById('flash-status').classList.contains('is-error'), true);
      assert.equal(doc.getElementById('flash-error-actions').hidden, false);
      assert.equal(doc.getElementById('tech-log-details').open, true);
      assert.equal(app.state.isBusy, false);
    }
  });

  it('T8: needsManualReplug=true fallback displays #done-replug-alert on Step 5', async () => {
    const fixture = await createMockFirmwareFixture();
    const runtimePort = new SimulatedZbt2Port({ kind: 'stock' });
    const downloadPort = new SimulatedDownloadPort();
    const esptool = createMockEsptool({ mac: 'de:ad:be:ef:00:01', resetMode: 'none' });

    const { doc, app, espRecorded } = createHarness({
      requestPortQueue: [runtimePort, downloadPort],
      fetchImpl: fixture.fetchImpl,
      esptool,
    });

    await app.init();
    await advancePrepareToConnect(doc);
    await clickEl(doc.getElementById('btn-connect'));
    await clickEl(doc.getElementById('btn-start'));
    await clickEl(doc.getElementById('btn-select-download-port'));

    assert.equal(espRecorded.hardResetCalled, false);
    assert.equal(doc.getElementById('step-5').hidden, false);
    assert.equal(doc.getElementById('done-replug-alert').hidden, false);
    assert.equal(doc.getElementById('done-ha-config').hidden, false);
  });

  it('T9: Revert to stock (with and without local stock .gbl) shows #done-revert-panel', async () => {
    const fixture = await createMockFirmwareFixture();

    // Case A: With local stock .gbl -> flashes MG24 XMODEM-CRC -> sends 'be' -> revert done
    {
      const runtimePort = new SimulatedZbt2Port({ kind: 'open-multipan' });
      const stockGbl = makeValidGblBytes(2 * realXmodem.BLOCK_SIZE + 5, 0x77);
      const { doc, app } = createHarness({
        requestPortQueue: [runtimePort],
        fetchImpl: fixture.fetchImpl,
      });

      await app.init();
      await advancePrepareToConnect(doc);
      await clickEl(doc.getElementById('btn-connect'));
      await selectRadio(doc.getElementById('radio-revert'));
      assert.equal(doc.getElementById('revert-options').hidden, false);

      await attachLocalFile(doc.getElementById('file-revert-gbl'), 'stock_mg24.gbl', stockGbl);
      await clickEl(doc.getElementById('btn-start'));

      assert.equal(runtimePort.bzSent, true);
      assert.equal(runtimePort.mg24Booted, true);
      assert.equal(runtimePort.receivedGblBlocks.length, 3);
      assert.equal(runtimePort.beSent, true);
      assert.equal(doc.getElementById('step-5').hidden, false);
      assert.equal(doc.getElementById('done-revert-panel').hidden, false);
      assert.match(doc.getElementById('done-revert-status').textContent, /Stock MG24 firmware was flashed/i);
      assert.equal(doc.getElementById('done-ha-config').hidden, true);
      assert.equal(doc.getElementById('done-replug-alert').hidden, true);
      assert.match(doc.getElementById('done-revert-panel').innerHTML, /NabuCasa\/zwave-esp-bridge\/releases/);
      assert.doesNotMatch(doc.getElementById('done-revert-panel').innerHTML, /connectzbt2\.home-assistant\.io/);
    }

    // Case B: Without local stock .gbl -> skips MG24 -> sends 'be' -> revert done
    {
      const runtimePort = new SimulatedZbt2Port({ kind: 'open-multipan' });
      const { doc, app } = createHarness({
        requestPortQueue: [runtimePort],
        fetchImpl: fixture.fetchImpl,
      });

      await app.init();
      await advancePrepareToConnect(doc);
      await clickEl(doc.getElementById('btn-connect'));
      await selectRadio(doc.getElementById('radio-revert'));
      await clickEl(doc.getElementById('btn-start'));

      assert.equal(runtimePort.bzSent, false);
      assert.equal(runtimePort.mg24Booted, false);
      assert.equal(runtimePort.beSent, true);
      assert.equal(doc.getElementById('step-5').hidden, false);
      assert.equal(doc.getElementById('done-revert-panel').hidden, false);
      assert.match(doc.getElementById('done-revert-status').textContent, /No firmware was changed/i);
      assert.equal(doc.getElementById('done-ha-config').hidden, true);
    }
  });

  it('T10: Offline mode (manifest.json 404) opens #local-files-details and completes install from local files', async () => {
    const fixture = await createMockFirmwareFixture({ manifestStatus: 404 });
    const runtimePort = new SimulatedZbt2Port({ kind: 'stock' });
    const downloadPort = new SimulatedDownloadPort();
    const esptool = createMockEsptool({ mac: '01:02:03:04:05:06', resetMode: 'writeReg' });

    const { doc, app, espRecorded } = createHarness({
      requestPortQueue: [runtimePort, downloadPort],
      fetchImpl: fixture.fetchImpl,
      esptool,
    });

    await app.init();
    assert.equal(app.state.manifest, null);
    assert.equal(doc.getElementById('release-meta').textContent, 'Offline mode');
    assert.equal(doc.getElementById('local-files-details').open, true);

    await advancePrepareToConnect(doc);
    await attachLocalFile(doc.getElementById('file-mg24-gbl'), 'local_mg24.gbl', fixture.gblBytes);
    await attachLocalFile(doc.getElementById('file-esp-merged'), 'local_merged.bin', fixture.mergedBytes);

    await clickEl(doc.getElementById('btn-connect'));
    await clickEl(doc.getElementById('btn-start'));
    assert.equal(runtimePort.mg24Booted, true);
    assert.equal(runtimePort.beSent, true);

    await clickEl(doc.getElementById('btn-select-download-port'));
    assert.deepEqual(espRecorded.writeFlashCalls[0].segments, [
      { address: 0x0, length: fixture.mergedBytes.length },
    ]);
    assert.equal(doc.getElementById('step-5').hidden, false);
    assert.equal(
      doc.getElementById('done-thread-path').textContent,
      '/dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_010203040506-if00'
    );
  });

  it('T11: User cancels port picker (NotFoundError) on Step 2 and Step 4 handoff without wedging UI', async () => {
    const fixture = await createMockFirmwareFixture();
    const cancelErr1 = Object.assign(new Error('User cancelled'), { name: 'NotFoundError' });
    const cancelErr2 = Object.assign(new Error('User cancelled'), { name: 'NotFoundError' });
    const runtimePort = new SimulatedZbt2Port({ kind: 'stock' });
    const downloadPort = new SimulatedDownloadPort();
    const esptool = createMockEsptool({ mac: 'fe:dc:ba:98:76:54', resetMode: 'writeReg' });

    const { doc, app } = createHarness({
      requestPortQueue: [cancelErr1, runtimePort, cancelErr2, downloadPort],
      fetchImpl: fixture.fetchImpl,
      esptool,
    });

    await app.init();
    await advancePrepareToConnect(doc);

    // Cancel on Step 2 Connect
    await clickEl(doc.getElementById('btn-connect'));
    assert.equal(app.state.step, 2);
    assert.equal(app.state.isBusy, false);
    assert.equal(doc.getElementById('btn-connect').disabled, false);
    assert.match(doc.getElementById('probe-status').textContent, /cancelled/i);

    // Retry Step 2 Connect -> succeeds into Step 3 (Choose)
    await clickEl(doc.getElementById('btn-connect'));
    assert.equal(app.state.step, 3);

    // Start flash -> enters Step 4 handoff
    await clickEl(doc.getElementById('btn-start'));
    assert.equal(doc.getElementById('port-handoff-box').hidden, false);

    // Cancel on Step 4 download port handoff -> reveals Back action so user isn't trapped
    await clickEl(doc.getElementById('btn-select-download-port'));
    assert.equal(app.state.step, 4);
    assert.equal(doc.getElementById('port-handoff-box').hidden, false);
    assert.equal(doc.getElementById('btn-select-download-port').disabled, false);
    assert.equal(doc.activeElement, doc.getElementById('btn-select-download-port'));
    assert.equal(doc.title, 'Flashing - Open-MultiPAN');
    assert.equal(doc.getElementById('flash-error-actions').hidden, false);
    assert.match(doc.getElementById('flash-status').textContent, /cancelled/i);

    // Retry download port handoff -> completes cleanly on Step 5
    await clickEl(doc.getElementById('btn-select-download-port'));
    assert.equal(app.state.step, 5);
    assert.equal(app.state.isBusy, false);
    assert.equal(doc.getElementById('step-5').hidden, false);
  });

  it('T12: Compressed multi-segment progress advances monotonically 0% -> 100% without stalling or exceeding 100%', async () => {
    const fixture = await createMockFirmwareFixture();
    const runtimePort = new SimulatedZbt2Port({ kind: 'open-multipan' });
    const downloadPort = new SimulatedDownloadPort();
    const esptool = createMockEsptool({
      mac: 'aa:bb:cc:dd:ee:ff',
      resetMode: 'writeReg',
      compressedProgressSteps: [
        // Segment 0 (0x29000 ota_data): compressed total 1200 B (< 8192 B raw)
        [
          [0, 1200],
          [600, 1200],
          [1200, 1200],
        ],
        // Segment 1 (0x30000 app): compressed total 18000 B (< 65536 B raw)
        [
          [0, 18000],
          [4500, 18000],
          [9000, 18000],
          [13500, 18000],
          [18000, 18000],
        ],
      ],
    });

    const { doc, app } = createHarness({
      requestPortQueue: [runtimePort, downloadPort],
      fetchImpl: fixture.fetchImpl,
      esptool,
    });

    const recordedWidths = [];
    const progressFill = doc.getElementById('progress-fill');
    const progressPct = doc.getElementById('progress-pct');
    progressFill._styleWatchers.push((prop, val) => {
      if (prop === 'width') {
        const match = /^(\d+)%$/.exec(String(val));
        assert.ok(match, `Progress width must be an integer percentage, got "${val}"`);
        const num = Number.parseInt(match[1], 10);
        recordedWidths.push(num);
      }
    });

    await app.init();
    await advancePrepareToConnect(doc);
    await clickEl(doc.getElementById('btn-connect'));
    await clickEl(doc.getElementById('btn-start'));
    await clickEl(doc.getElementById('btn-select-download-port'));

    assert.ok(recordedWidths.length >= 10, `Expected >= 10 progress updates, got ${recordedWidths.length}`);
    assert.equal(recordedWidths[0], 0, 'Progress must start at 0%');
    assert.equal(recordedWidths.at(-1), 100, 'Progress must end at 100%');
    assert.equal(progressFill.style.width, '100%');
    assert.equal(progressPct.textContent, '100%');

    for (let i = 0; i < recordedWidths.length; i += 1) {
      assert.ok(
        recordedWidths[i] >= 0 && recordedWidths[i] <= 100,
        `Progress ${recordedWidths[i]}% out of [0, 100] bounds`
      );
      if (i > 0) {
        assert.ok(
          recordedWidths[i] >= recordedWidths[i - 1],
          `Progress regressed from ${recordedWidths[i - 1]}% to ${recordedWidths[i]}%`
        );
      }
    }

    // Confirm Phase 2 ESP32 compressed callbacks moved smoothly through (50, 100)
    const espIntermediate = recordedWidths.filter((p) => p > 50 && p < 100);
    assert.ok(
      espIntermediate.length >= 3,
      `Expected >= 3 intermediate ESP32 progress values in (50, 100), got ${JSON.stringify(espIntermediate)}`
    );
  });

  it('T13: Prepare step navigation (Continue / Skip -> Connect -> Back -> Prepare)', async () => {
    const fixture = await createMockFirmwareFixture();
    const { doc, app } = createHarness({
      fetchImpl: fixture.fetchImpl,
    });

    await app.init();
    const indicators = doc.querySelectorAll('[data-step-indicator]');

    assert.equal(app.state.step, 1);
    assert.equal(doc.getElementById('step-1').hidden, false);
    assert.equal(doc.getElementById('step-2').hidden, true);
    assert.equal(indicators[0].classList.contains('is-active'), true);
    assert.equal(indicators[0].getAttribute('aria-current'), 'step');
    assert.equal(indicators[1].classList.contains('is-active'), false);
    assert.equal(indicators[1].getAttribute('aria-current'), null);

    // Continue -> Step 2 (Connect)
    await clickEl(doc.getElementById('btn-prepare-continue'));
    assert.equal(app.state.step, 2);
    assert.equal(doc.getElementById('step-1').hidden, true);
    assert.equal(doc.getElementById('step-2').hidden, false);
    assert.equal(indicators[0].classList.contains('is-done'), true);
    assert.equal(indicators[0].getAttribute('aria-current'), null);
    assert.equal(indicators[1].classList.contains('is-active'), true);
    assert.equal(indicators[1].getAttribute('aria-current'), 'step');

    // Back -> Step 1 (Prepare)
    await clickEl(doc.getElementById('btn-connect-back'));
    assert.equal(app.state.step, 1);
    assert.equal(doc.getElementById('step-1').hidden, false);
    assert.equal(doc.getElementById('step-2').hidden, true);
    assert.equal(indicators[0].classList.contains('is-active'), true);
    assert.equal(indicators[0].getAttribute('aria-current'), 'step');
    assert.equal(indicators[0].classList.contains('is-done'), false);
    assert.equal(indicators[1].getAttribute('aria-current'), null);

    // Skip -> Step 2 (Connect)
    await clickEl(doc.getElementById('btn-prepare-skip'));
    assert.equal(app.state.step, 2);
    assert.equal(doc.getElementById('step-1').hidden, true);
    assert.equal(doc.getElementById('step-2').hidden, false);
    assert.equal(indicators[0].classList.contains('is-done'), true);
    assert.equal(indicators[1].classList.contains('is-active'), true);
  });

  it('T14: Done step shows #done-rollback on install, hides it on revert, and #btn-flash-another resets cleanly to Connect', async () => {
    const fixture = await createMockFirmwareFixture();

    // Case A: Install -> #done-rollback visible -> #btn-flash-another resets to Step 2 (Connect)
    {
      const runtimePort = new SimulatedZbt2Port({ kind: 'stock' });
      const downloadPort = new SimulatedDownloadPort();
      const esptool = createMockEsptool({ mac: 'aa:bb:cc:dd:ee:ff', resetMode: 'writeReg' });
      const { doc, app } = createHarness({
        requestPortQueue: [runtimePort, downloadPort],
        fetchImpl: fixture.fetchImpl,
        esptool,
      });

      await app.init();
      await advancePrepareToConnect(doc);
      await clickEl(doc.getElementById('btn-connect'));
      await clickEl(doc.getElementById('btn-start'));
      await clickEl(doc.getElementById('btn-select-download-port'));

      assert.equal(app.state.step, 5);
      assert.equal(doc.getElementById('step-5').hidden, false);
      assert.equal(doc.getElementById('done-ha-config').hidden, false);
      assert.equal(doc.getElementById('done-rollback').hidden, false);
      assert.equal(doc.getElementById('done-revert-panel').hidden, true);

      await clickEl(doc.getElementById('btn-flash-another'));
      assert.equal(app.state.step, 2);
      assert.equal(doc.getElementById('step-2').hidden, false);
      assert.equal(doc.getElementById('step-5').hidden, true);
      assert.equal(app.state.port, null);
      assert.equal(app.state.probe, null);
      assert.equal(app.state.isBusy, false);
    }

    // Case B: Revert -> #done-rollback hidden, #done-revert-panel visible
    {
      const runtimePort = new SimulatedZbt2Port({ kind: 'open-multipan' });
      const { doc, app } = createHarness({
        requestPortQueue: [runtimePort],
        fetchImpl: fixture.fetchImpl,
      });

      await app.init();
      await advancePrepareToConnect(doc);
      await clickEl(doc.getElementById('btn-connect'));
      await selectRadio(doc.getElementById('radio-revert'));
      await clickEl(doc.getElementById('btn-start'));

      assert.equal(app.state.step, 5);
      assert.equal(doc.getElementById('done-revert-panel').hidden, false);
      assert.equal(doc.getElementById('done-ha-config').hidden, true);
      assert.equal(doc.getElementById('done-rollback').hidden, true);
      assert.match(doc.getElementById('done-revert-panel').innerHTML, /REVERT_TO_STOCK\.md/);
    }
  });

  it('T15: Flash error #btn-back-to-actions returns to Choose (Step 3) with isBusy === false', async () => {
    const fixture = await createMockFirmwareFixture({ corruptAsset: 'open_multipan_zbt2.gbl' });
    const runtimePort = new SimulatedZbt2Port({ kind: 'stock' });
    const { doc, app } = createHarness({
      requestPortQueue: [runtimePort],
      fetchImpl: fixture.fetchImpl,
    });

    await app.init();
    await advancePrepareToConnect(doc);
    await clickEl(doc.getElementById('btn-connect'));
    assert.equal(app.state.step, 3);

    const ok = await app.startFlashWorkflow('factory');
    assert.equal(ok, false);
    assert.equal(app.state.step, 4);
    assert.equal(doc.getElementById('step-4').hidden, false);
    assert.equal(doc.getElementById('flash-error-actions').hidden, false);

    await clickEl(doc.getElementById('btn-back-to-actions'));
    assert.equal(app.state.step, 3);
    assert.equal(doc.getElementById('step-3').hidden, false);
    assert.equal(doc.getElementById('step-4').hidden, true);
    assert.equal(app.state.isBusy, false);
    assert.equal(app.state.pendingEspJob, null);
    assert.equal(doc.getElementById('btn-start').disabled, false);
  });

  it('T16: Offline mode Step 3 guard disables #btn-start when required local files are missing and #btn-offline-go-connect returns to Step 2', async () => {
    const fixture = await createMockFirmwareFixture({ manifestStatus: 404 });
    const stockPort = new SimulatedZbt2Port({ kind: 'stock' });
    const ompPort = new SimulatedZbt2Port({ kind: 'open-multipan' });

    const { doc, app } = createHarness({
      requestPortQueue: [stockPort, ompPort],
      fetchImpl: fixture.fetchImpl,
    });

    await app.init();
    assert.equal(app.state.manifest, null);
    await advancePrepareToConnect(doc);

    // Stock ZBT-2 with no local files -> Step 3 blocks factory install and shows inline notice
    await clickEl(doc.getElementById('btn-connect'));
    assert.equal(app.state.step, 3);
    assert.equal(doc.getElementById('offline-missing-note').hidden, false);
    assert.equal(doc.getElementById('btn-start').disabled, true);

    // Revert in offline mode does not require files -> unlocks #btn-start and hides notice
    await selectRadio(doc.getElementById('radio-revert'));
    assert.equal(doc.getElementById('offline-missing-note').hidden, true);
    assert.equal(doc.getElementById('btn-start').disabled, false);

    // Switch back to factory -> blocked again, then click #btn-offline-go-connect
    await selectRadio(doc.getElementById('radio-factory'));
    assert.equal(doc.getElementById('offline-missing-note').hidden, false);
    doc.getElementById('local-files-details').open = false;
    await clickEl(doc.getElementById('btn-offline-go-connect'));
    assert.equal(app.state.step, 2);
    assert.equal(doc.getElementById('step-2').hidden, false);
    assert.equal(doc.getElementById('local-files-details').open, true);

    // Connect Open-MultiPAN (upgrade selected): attach only ota_data + app (no mg24 .gbl)
    await attachLocalFile(doc.getElementById('file-esp-otadata'), 'ota.bin', fixture.otaDataBytes);
    await attachLocalFile(doc.getElementById('file-esp-app'), 'app.bin', fixture.appBytes);
    await clickEl(doc.getElementById('btn-connect'));
    assert.equal(app.state.step, 3);
    assert.equal(doc.getElementById('radio-upgrade').checked, true);
    assert.equal(doc.getElementById('offline-missing-note').hidden, false);
    assert.equal(doc.getElementById('btn-start').disabled, true);

    // Checking #chk-skip-mg24 satisfies upgrade file requirement -> enables #btn-start
    const chkSkip = doc.getElementById('chk-skip-mg24');
    chkSkip.checked = true;
    await chkSkip.dispatchEvent('change');
    assert.equal(doc.getElementById('offline-missing-note').hidden, true);
    assert.equal(doc.getElementById('btn-start').disabled, false);
  });

  it('T17: Start over (#btn-flash-another) and #btn-rollback-reconnect reset #chk-skip-mg24 and return to Step 2', async () => {
    const fixture = await createMockFirmwareFixture();

    // Case A: #btn-flash-another has "Start over" label and resets #chk-skip-mg24
    {
      const runtimePort = new SimulatedZbt2Port({ kind: 'open-multipan' });
      const downloadPort = new SimulatedDownloadPort();
      const esptool = createMockEsptool({ mac: 'aa:bb:cc:dd:ee:ff', resetMode: 'writeReg' });
      const { doc, app } = createHarness({
        requestPortQueue: [runtimePort, downloadPort],
        fetchImpl: fixture.fetchImpl,
        esptool,
      });

      await app.init();
      assert.equal(doc.getElementById('btn-flash-another').textContent, 'Start over');
      await advancePrepareToConnect(doc);
      await clickEl(doc.getElementById('btn-connect'));
      doc.getElementById('chk-skip-mg24').checked = true;
      await clickEl(doc.getElementById('btn-start'));
      await clickEl(doc.getElementById('btn-select-download-port'));
      assert.equal(app.state.step, 5);

      await clickEl(doc.getElementById('btn-flash-another'));
      assert.equal(app.state.step, 2);
      assert.equal(doc.getElementById('chk-skip-mg24').checked, false);
    }

    // Case B: #btn-rollback-reconnect inside #done-rollback resets to Step 2
    {
      const runtimePort = new SimulatedZbt2Port({ kind: 'open-multipan' });
      const downloadPort = new SimulatedDownloadPort();
      const esptool = createMockEsptool({ mac: 'aa:bb:cc:dd:ee:ff', resetMode: 'writeReg' });
      const { doc, app } = createHarness({
        requestPortQueue: [runtimePort, downloadPort],
        fetchImpl: fixture.fetchImpl,
        esptool,
      });

      await app.init();
      await advancePrepareToConnect(doc);
      await clickEl(doc.getElementById('btn-connect'));
      doc.getElementById('chk-skip-mg24').checked = true;
      await clickEl(doc.getElementById('btn-start'));
      await clickEl(doc.getElementById('btn-select-download-port'));
      assert.equal(app.state.step, 5);

      await clickEl(doc.getElementById('btn-rollback-reconnect'));
      assert.equal(app.state.step, 2);
      assert.equal(doc.getElementById('step-2').hidden, false);
      assert.equal(app.state.port, null);
      assert.equal(app.state.probe, null);
      assert.equal(doc.getElementById('chk-skip-mg24').checked, false);
    }
  });

  it('T18: Manifest hardening rejects invalid repository slug and unsafe entry.path before fetching', async () => {
    const fetchedUrls = [];
    const maliciousManifest = {
      available: true,
      version: 'v0.2.4',
      repository: 'javascript:alert(1)//evil',
      files: {
        'open_multipan_zbt2.gbl': {
          path: 'https://evil.example/open_multipan_zbt2.gbl',
          sha256: '0'.repeat(64),
          size: 128,
        },
        'zbt2_multipan_bridge_ncp_merged.bin': {
          path: 'firmware/latest/../../etc/passwd',
          sha256: '0'.repeat(64),
          size: 128,
        },
      },
    };

    const fetchImpl = async (url) => {
      fetchedUrls.push(url);
      if (url === './firmware/latest/manifest.json') {
        return {
          ok: true,
          status: 200,
          async json() {
            return maliciousManifest;
          },
        };
      }
      throw new Error(`Should never fetch unsafe URL: ${url}`);
    };

    const runtimePort = new SimulatedZbt2Port({ kind: 'stock' });
    const { doc, app } = createHarness({
      requestPortQueue: [runtimePort],
      fetchImpl,
    });

    await app.init();
    // Invalid repository must not overwrite default repo-link href
    assert.equal(
      doc.getElementById('repo-link').href,
      'https://github.com/gregoreesmaa/open-multipan'
    );

    await advancePrepareToConnect(doc);
    await clickEl(doc.getElementById('btn-connect'));
    const writesAfterProbe = runtimePort.totalWrites;

    const ok = await app.startFlashWorkflow('factory');
    assert.equal(ok, false);
    assert.deepEqual(fetchedUrls, ['./firmware/latest/manifest.json']);
    assert.equal(runtimePort.totalWrites, writesAfterProbe);
    assert.match(doc.getElementById('flash-status').textContent, /Invalid manifest asset path/i);
  });

  it('T19: Passthrough Open-MultiPAN disables Upgrade radio and blocks startFlashWorkflow("upgrade")', async () => {
    const fixture = await createMockFirmwareFixture();
    const ptPort = new SimulatedZbt2Port({ kind: 'open-multipan', variant: 'passthrough' });
    const { doc, app } = createHarness({
      requestPortQueue: [ptPort],
      fetchImpl: fixture.fetchImpl,
    });

    await app.init();
    await advancePrepareToConnect(doc);
    await clickEl(doc.getElementById('btn-connect'));

    assert.equal(app.state.step, 3);
    assert.equal(app.state.probe.isPassthrough, true);
    assert.equal(doc.getElementById('radio-upgrade').disabled, true);
    assert.equal(doc.getElementById('upgrade-stock-note').hidden, false);
    assert.equal(doc.getElementById('radio-factory').checked, true);

    const blocked = await app.startFlashWorkflow('upgrade');
    assert.equal(blocked, false);
    assert.equal(app.state.step, 3);
  });

  it('T20: Direct 303a:0009 download-mode recovery skips probe/MG24 and flashes ESP32-S3 directly', async () => {
    const fixture = await createMockFirmwareFixture();

    // Case A: Direct 303a:0009 Install (0x0)
    {
      const dlPort = new SimulatedDownloadPort();
      const esptool = createMockEsptool({ mac: '12:34:56:78:9a:bc', resetMode: 'writeReg' });
      const { doc, app, espRecorded } = createHarness({
        requestPortQueue: [dlPort],
        fetchImpl: fixture.fetchImpl,
        esptool,
      });

      await app.init();
      await advancePrepareToConnect(doc);
      await clickEl(doc.getElementById('btn-connect'));

      assert.equal(app.state.step, 3);
      assert.equal(app.state.probe.isDownloadMode, true);
      assert.match(doc.getElementById('detected-line').textContent, /303a:0009/);
      assert.equal(doc.getElementById('chk-skip-mg24').checked, true);
      assert.equal(doc.getElementById('chk-skip-mg24').disabled, true);
      assert.equal(doc.getElementById('radio-revert').disabled, true);
      assert.equal(doc.getElementById('radio-factory').checked, true);
      // NVS wipe guard MUST protect 303a:0009 Install until confirmed
      assert.equal(doc.getElementById('install-wipe-guard').hidden, false);
      assert.match(doc.getElementById('install-wipe-text').textContent, /0x9000 NVS/i);
      assert.equal(doc.getElementById('btn-start').disabled, true);
      const blocked = await app.startFlashWorkflow('factory');
      assert.equal(blocked, false);

      const chkWipe = doc.getElementById('chk-confirm-wipe');
      chkWipe.checked = true;
      await chkWipe.dispatchEvent('change');
      assert.equal(doc.getElementById('btn-start').disabled, false);

      await clickEl(doc.getElementById('btn-start'));
      assert.equal(app.state.step, 5);
      assert.deepEqual(espRecorded.writeFlashCalls[0].segments, [
        { address: 0x0, length: fixture.mergedBytes.length },
      ]);
    }

    // Case B: Direct 303a:0009 Upgrade (0x29000 + 0x30000)
    {
      const dlPort = new SimulatedDownloadPort();
      const esptool = createMockEsptool({ mac: '12:34:56:78:9a:bc', resetMode: 'writeReg' });
      const { doc, app, espRecorded } = createHarness({
        requestPortQueue: [dlPort],
        fetchImpl: fixture.fetchImpl,
        esptool,
      });

      await app.init();
      await advancePrepareToConnect(doc);
      await clickEl(doc.getElementById('btn-connect'));
      await selectRadio(doc.getElementById('radio-upgrade'));
      assert.equal(doc.getElementById('upgrade-download-note').hidden, false);
      await clickEl(doc.getElementById('btn-start'));

      assert.equal(app.state.step, 5);
      assert.deepEqual(espRecorded.writeFlashCalls[0].segments, [
        { address: 0x29000, length: fixture.otaDataBytes.length },
        { address: 0x30000, length: fixture.appBytes.length },
      ]);
    }
  });

  it('T21: Step 4 Back (#btn-back-to-actions) when pendingEspJob is active resets wizard to Step 2 Connect', async () => {
    const fixture = await createMockFirmwareFixture();
    const runtimePort = new SimulatedZbt2Port({ kind: 'stock' });
    const cancelErr = Object.assign(new Error('User cancelled'), { name: 'NotFoundError' });
    const { doc, app } = createHarness({
      requestPortQueue: [runtimePort, cancelErr],
      fetchImpl: fixture.fetchImpl,
    });

    await app.init();
    await advancePrepareToConnect(doc);
    await clickEl(doc.getElementById('btn-connect'));
    await clickEl(doc.getElementById('btn-start'));
    assert.ok(app.state.pendingEspJob);

    // Cancel port picker -> reveals #btn-back-to-actions -> clicking it resets to Step 2 Connect
    await clickEl(doc.getElementById('btn-select-download-port'));
    assert.equal(doc.getElementById('flash-error-actions').hidden, false);
    await clickEl(doc.getElementById('btn-back-to-actions'));

    assert.equal(app.state.step, 2);
    assert.equal(doc.getElementById('step-2').hidden, false);
    assert.equal(app.state.port, null);
    assert.equal(app.state.probe, null);
    assert.equal(app.state.pendingEspJob, null);
    assert.equal(app.state.isBusy, false);
  });

  it('T22: Final RTC WDT writeReg returning cleanly (SLIP ACK before WDT reset) keeps needsManualReplug=false (#done-replug-alert hidden)', async () => {
    const fixture = await createMockFirmwareFixture();
    const runtimePort = new SimulatedZbt2Port({ kind: 'stock' });
    const downloadPort = new SimulatedDownloadPort();
    const esptool = createMockEsptool({
      mac: 'aa:bb:cc:dd:ee:ff',
      resetMode: 'writeRegNoDisconnect',
    });

    const { doc, app, espRecorded } = createHarness({
      requestPortQueue: [runtimePort, downloadPort],
      fetchImpl: fixture.fetchImpl,
      esptool,
    });

    await app.init();
    await advancePrepareToConnect(doc);
    await clickEl(doc.getElementById('btn-connect'));
    await clickEl(doc.getElementById('btn-start'));
    await clickEl(doc.getElementById('btn-select-download-port'));

    assert.deepEqual(espRecorded.regWrites, [
      [0x6000812c, 0],
      [0x600080b0, 0x50d83aa1],
      [0x6000809c, 2000],
      [0x60008098, 0xc0001800],
    ]);
    assert.equal(doc.getElementById('step-5').hidden, false);
    assert.equal(doc.getElementById('done-replug-alert').hidden, true);
  });

  it('T23: Unknown firmwareKind fails closed by disabling Upgrade radio and blocking startFlashWorkflow("upgrade")', async () => {
    const fixture = await createMockFirmwareFixture();
    const unknownPort = new SimulatedZbt2Port({ kind: 'unknown' });
    const { doc, app } = createHarness({
      requestPortQueue: [unknownPort],
      fetchImpl: fixture.fetchImpl,
    });

    await app.init();
    await advancePrepareToConnect(doc);
    await clickEl(doc.getElementById('btn-connect'));

    assert.equal(app.state.step, 3);
    assert.equal(app.state.probe.firmwareKind, 'unknown');
    assert.equal(app.state.probe.isOpenMultiPan, false);
    assert.equal(app.state.probe.isStock, false);
    assert.equal(doc.getElementById('radio-upgrade').disabled, true);
    assert.equal(doc.getElementById('upgrade-stock-note').hidden, false);
    assert.equal(doc.getElementById('radio-factory').checked, true);

    const blocked = await app.startFlashWorkflow('upgrade');
    assert.equal(blocked, false);
    assert.equal(app.state.step, 3);
  });

  it('T24: beforeunload prevents accidental tab close during STEP.FLASH (busy or pendingEspJob) and allows unload when idle', async () => {
    const fixture = await createMockFirmwareFixture();
    const runtimePort = new SimulatedZbt2Port({ kind: 'stock' });
    const { doc, win, app } = createHarness({
      requestPortQueue: [runtimePort],
      fetchImpl: fixture.fetchImpl,
    });

    await app.init();
    await advancePrepareToConnect(doc);

    // Idle on Step 2 -> beforeunload must NOT call preventDefault
    let prevented = false;
    win.dispatchEvent({
      type: 'beforeunload',
      preventDefault() {
        prevented = true;
      },
      returnValue: undefined,
    });
    assert.equal(prevented, false);

    // Enter Step 4 handoff (pendingEspJob active) -> beforeunload MUST preventDefault
    await clickEl(doc.getElementById('btn-connect'));
    await clickEl(doc.getElementById('btn-start'));
    assert.equal(app.state.step, 4);
    assert.ok(app.state.pendingEspJob);

    const evt = {
      type: 'beforeunload',
      preventDefault() {
        prevented = true;
      },
      returnValue: undefined,
    };
    win.dispatchEvent(evt);
    assert.equal(prevented, true);
    assert.equal(evt.returnValue, '');
  });

  it('T25: resetWizard() clears stale localFiles, input values, and resets status labels to Auto/Skipped', async () => {
    const fixture = await createMockFirmwareFixture({ manifestStatus: 404 });
    const { doc, app } = createHarness({
      fetchImpl: fixture.fetchImpl,
    });

    await app.init();
    await advancePrepareToConnect(doc);
    await attachLocalFile(doc.getElementById('file-mg24-gbl'), 'custom.gbl', fixture.gblBytes);
    await attachLocalFile(doc.getElementById('file-esp-merged'), 'merged.bin', fixture.mergedBytes);
    await attachLocalFile(doc.getElementById('file-revert-gbl'), 'stock.gbl', fixture.gblBytes);

    assert.ok(app.state.localFiles.mg24Gbl);
    assert.ok(app.state.localFiles.espMerged);
    assert.ok(app.state.localFiles.revertGbl);

    await app.resetWizard();

    assert.equal(app.state.localFiles.mg24Gbl, null);
    assert.equal(app.state.localFiles.espMerged, null);
    assert.equal(app.state.localFiles.espOtaData, null);
    assert.equal(app.state.localFiles.espApp, null);
    assert.equal(app.state.localFiles.revertGbl, null);
    assert.equal(doc.getElementById('file-mg24-gbl-status').textContent, 'Auto');
    assert.equal(doc.getElementById('file-esp-merged-status').textContent, 'Auto');
    assert.equal(doc.getElementById('file-revert-gbl-status').textContent, 'Skipped');
  });

  it('T26: Custom file inputs eagerly reject invalid headers and clear state.localFiles', async () => {
    const fixture = await createMockFirmwareFixture({ manifestStatus: 404 });
    const { doc, app } = createHarness({
      fetchImpl: fixture.fetchImpl,
    });

    await app.init();
    await advancePrepareToConnect(doc);

    // Invalid .gbl (app binary in .gbl slot)
    await attachLocalFile(doc.getElementById('file-mg24-gbl'), 'wrong.bin', fixture.appBytes);
    assert.equal(app.state.localFiles.mg24Gbl, null);
    assert.match(doc.getElementById('file-mg24-gbl-status').textContent, /Invalid:/);
    assert.equal(doc.getElementById('file-mg24-gbl-status').classList.contains('is-error'), true);

    // App binary in merged (0x0) slot
    await attachLocalFile(
      doc.getElementById('file-esp-merged'),
      'app_only.bin',
      makeValidAppBytes(0x30200)
    );
    assert.equal(app.state.localFiles.espMerged, null);
    assert.match(doc.getElementById('file-esp-merged-status').textContent, /Invalid:.*App-only/i);

    // Non-0xFF bytes in ota_data (0x29000) slot
    await attachLocalFile(
      doc.getElementById('file-esp-otadata'),
      'bad_ota.bin',
      makePatternBytes(8192, 0x11)
    );
    assert.equal(app.state.localFiles.espOtaData, null);
    assert.match(doc.getElementById('file-esp-otadata-status').textContent, /Invalid:/);

    // Merged image in app (0x30000) slot
    await attachLocalFile(
      doc.getElementById('file-esp-app'),
      'merged_wrong.bin',
      fixture.mergedBytes
    );
    assert.equal(app.state.localFiles.espApp, null);
    assert.match(doc.getElementById('file-esp-app-status').textContent, /Invalid:/);
  });

  it('T27: navigator.serial disconnect on Step 3 resets to Step 2 with warning', async () => {
    const fixture = await createMockFirmwareFixture();
    const runtimePort = new SimulatedZbt2Port({ kind: 'open-multipan' });
    const { doc, nav, app } = createHarness({
      requestPortQueue: [runtimePort],
      fetchImpl: fixture.fetchImpl,
    });

    await app.init();
    await advancePrepareToConnect(doc);
    await clickEl(doc.getElementById('btn-connect'));
    assert.equal(app.state.step, 3);

    nav.serial.dispatchEvent({ type: 'disconnect', target: runtimePort });

    assert.equal(app.state.step, 2);
    assert.equal(app.state.port, null);
    assert.equal(doc.getElementById('probe-status').hidden, false);
    assert.match(doc.getElementById('probe-status').textContent, /ZBT-2 disconnected/i);
    assert.match(doc.getElementById('probe-status').className, /is-warning/);
  });

  it('T28: Real-silicon Stock (2026.12.0) -> Install (0x0) -> reconnect as Open-MultiPAN (version 1 + variant=ncp) -> Upgrade (0x29000+0x30000)', async () => {
    const fixture = await createMockFirmwareFixture();
    const stockPort = new SimulatedZbt2Port({ kind: 'stock', version: '2026.12.0' });
    const dlPort1 = new SimulatedDownloadPort();
    const ompPort = new SimulatedZbt2Port({ kind: 'open-multipan', version: '1', variant: 'ncp' });
    const dlPort2 = new SimulatedDownloadPort();
    const esptool = createMockEsptool({ mac: '30:ed:a0:12:34:56', resetMode: 'writeReg' });

    const { doc, app, espRecorded } = createHarness({
      requestPortQueue: [stockPort, dlPort1, ompPort, dlPort2],
      fetchImpl: fixture.fetchImpl,
      esptool,
    });

    await app.init();
    await advancePrepareToConnect(doc);

    // Phase A: Connect real-silicon Stock ZBT-2 (2026.12.0) and run Install (0x0 merged)
    await clickEl(doc.getElementById('btn-connect'));
    assert.equal(app.state.step, 3);
    assert.equal(doc.getElementById('detected-line').textContent, 'Detected: Stock Connect ZBT-2 (2026.12.0)');
    assert.equal(doc.getElementById('radio-factory').checked, true);
    assert.equal(doc.getElementById('radio-upgrade').disabled, true);

    await clickEl(doc.getElementById('btn-start'));
    await clickEl(doc.getElementById('btn-select-download-port'));
    assert.equal(app.state.step, 5);
    assert.equal(espRecorded.writeFlashCalls.length, 1);
    assert.deepEqual(espRecorded.writeFlashCalls[0].segments, [
      { address: 0x0, length: fixture.mergedBytes.length },
    ]);

    // Click Start over -> Step 2 Connect
    await clickEl(doc.getElementById('btn-flash-another'));
    assert.equal(app.state.step, 2);

    // Phase B: Reconnect as real-silicon Open-MultiPAN v0.1.1 (version 1 + variant=ncp)
    await clickEl(doc.getElementById('btn-connect'));
    assert.equal(app.state.step, 3);
    assert.equal(
      doc.getElementById('detected-line').textContent,
      'Detected: Open-MultiPAN (Onboard NCP)',
      'Bare protocol integer version "1" must display variant label, NOT "(1)"'
    );
    assert.equal(doc.getElementById('radio-upgrade').checked, true);
    assert.equal(doc.getElementById('radio-upgrade').disabled, false);

    // Run NVS-safe Upgrade (0x29000 + 0x30000 only)
    await clickEl(doc.getElementById('btn-start'));
    await clickEl(doc.getElementById('btn-select-download-port'));
    assert.equal(app.state.step, 5);
    assert.equal(espRecorded.writeFlashCalls.length, 2);
    assert.deepEqual(espRecorded.writeFlashCalls[1].segments, [
      { address: 0x29000, length: fixture.otaDataBytes.length },
      { address: 0x30000, length: fixture.appBytes.length },
    ]);

    // Also verify detected-line formatting for passthrough, absent variant, and semver version
    for (const [opts, expectedLabel] of [
      [{ kind: 'open-multipan', version: '1', variant: 'passthrough' }, 'Detected: Open-MultiPAN (Passthrough)'],
      [{ kind: 'open-multipan', version: '1', variant: null }, 'Detected: Open-MultiPAN'],
      [{ kind: 'open-multipan', version: '0.1.1', variant: 'ncp' }, 'Detected: Open-MultiPAN (0.1.1)'],
    ]) {
      const p = new SimulatedZbt2Port(opts);
      const h = createHarness({ requestPortQueue: [p], fetchImpl: fixture.fetchImpl });
      await h.app.init();
      await advancePrepareToConnect(h.doc);
      await clickEl(h.doc.getElementById('btn-connect'));
      assert.equal(h.doc.getElementById('detected-line').textContent, expectedLabel);
    }
  });

  it('T29: web/index.html static integrity - same-origin favicon.svg, SEO/OG/Twitter tags, og-image/robots/sitemap, and CSP img-src self with zero data: links', () => {
    assert.match(
      INDEX_HTML,
      /<link\s+rel="icon"\s+href="\.\/favicon\.svg"\s+type="image\/svg\+xml">/i,
      'web/index.html must link same-origin ./favicon.svg'
    );
    assert.match(
      INDEX_HTML,
      /<link\s+rel="canonical"\s+href="https:\/\/gregoreesmaa\.github\.io\/open-multipan\/">/i,
      'web/index.html must declare canonical URL'
    );
    assert.match(
      INDEX_HTML,
      /<meta\s+property="og:image"\s+content="https:\/\/gregoreesmaa\.github\.io\/open-multipan\/og-image\.png">/i,
      'web/index.html must declare valid og:image URL'
    );
    assert.match(
      INDEX_HTML,
      /<meta\s+name="twitter:card"\s+content="summary_large_image">/i,
      'web/index.html must declare twitter:card summary_large_image'
    );
    assert.match(
      INDEX_HTML,
      /http-equiv="Content-Security-Policy"[^>]*img-src 'self'/i,
      'CSP meta tag must allow img-src self'
    );
    assert.doesNotMatch(
      INDEX_HTML,
      /<link[^>]+href\s*=\s*["']data:/i,
      'web/index.html must NOT use data: URI links'
    );
    assert.doesNotMatch(
      INDEX_HTML,
      /Content-Security-Policy[^>]*data:/i,
      'CSP meta tag must NOT allow data:'
    );

    const faviconPath = new URL('../favicon.svg', import.meta.url);
    assert.equal(fs.existsSync(faviconPath), true, 'web/favicon.svg must exist');
    const svg = fs.readFileSync(faviconPath, 'utf8').trim();
    assert.ok(svg.startsWith('<svg ') && svg.endsWith('</svg>'), 'web/favicon.svg must be valid SVG');
    assert.equal(svg.includes('\r'), false, 'web/favicon.svg must use LF line endings');
    const externalRefs = svg.replace('xmlns="http://www.w3.org/2000/svg"', '');
    assert.doesNotMatch(externalRefs, /https?:\/\//i, 'web/favicon.svg must have zero external URL refs');

    const ogImagePath = new URL('../og-image.png', import.meta.url);
    assert.equal(fs.existsSync(ogImagePath), true, 'web/og-image.png must exist');
    const ogPng = fs.readFileSync(ogImagePath);
    assert.ok(ogPng.length > 8, 'web/og-image.png must be non-empty');
    assert.deepEqual(
      [...ogPng.subarray(0, 8)],
      [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a],
      'web/og-image.png must have a valid PNG signature'
    );

    const robotsPath = new URL('../robots.txt', import.meta.url);
    assert.equal(fs.existsSync(robotsPath), true, 'web/robots.txt must exist');
    const robots = fs.readFileSync(robotsPath, 'utf8');
    assert.equal(robots.includes('\r'), false, 'web/robots.txt must use LF line endings');
    assert.match(robots, /Sitemap:\s+https:\/\/gregoreesmaa\.github\.io\/open-multipan\/sitemap\.xml/);

    const sitemapPath = new URL('../sitemap.xml', import.meta.url);
    assert.equal(fs.existsSync(sitemapPath), true, 'web/sitemap.xml must exist');
    const sitemap = fs.readFileSync(sitemapPath, 'utf8');
    assert.equal(sitemap.includes('\r'), false, 'web/sitemap.xml must use LF line endings');
    assert.match(sitemap, /<loc>https:\/\/gregoreesmaa\.github\.io\/open-multipan\/<\/loc>/);
  });

  it('T30: Phase 1 MG24 XMODEM failure sets mg24Interrupted and disables #chk-skip-mg24 on retry', async () => {
    const fixture = await createMockFirmwareFixture();
    const failPort = new SimulatedZbt2Port({
      kind: 'open-multipan',
      version: '1',
      variant: 'ncp',
      canAtGblBlock: 1,
    });
    const { doc, app } = createHarness({
      requestPortQueue: [failPort],
      fetchImpl: fixture.fetchImpl,
    });

    await app.init();
    await advancePrepareToConnect(doc);
    await clickEl(doc.getElementById('btn-connect'));
    assert.equal(app.state.step, 3);
    assert.equal(doc.getElementById('radio-upgrade').checked, true);
    assert.equal(doc.getElementById('chk-skip-mg24').disabled, false);

    // Start upgrade -> MG24 XMODEM aborts on CAN
    const ok = await app.startFlashWorkflow('upgrade');
    assert.equal(ok, false);
    assert.equal(app.state.mg24Interrupted, true);
    assert.equal(app.state.isBusy, false);
    assert.equal(doc.getElementById('flash-error-actions').hidden, false);
    assert.match(doc.getElementById('flash-status').textContent, /MG24 radio flash interrupted/i);

    // Return to Step 3 -> #chk-skip-mg24 must be unchecked and disabled so user cannot skip MG24
    await clickEl(doc.getElementById('btn-back-to-actions'));
    assert.equal(app.state.step, 3);
    assert.equal(doc.getElementById('chk-skip-mg24').checked, false);
    assert.equal(doc.getElementById('chk-skip-mg24').disabled, true);
  });

  it('T31: A11y polish - Step 3 heading, tabindex=-1 headings, ARIA roles/labels, and dynamic doc.title', async () => {
    const fixture = await createMockFirmwareFixture();
    const { doc, app } = createHarness({ fetchImpl: fixture.fetchImpl });
    const initialTitle = doc.title;
    assert.match(initialTitle, /Open-MultiPAN/);

    // Static HTML a11y checks
    assert.match(
      INDEX_HTML,
      /<section id="step-3"[\s\S]*?<h2 class="section-heading" tabindex="-1">Choose action<\/h2>\s*<p id="detected-line"/
    );
    const stepHeadingMatches = INDEX_HTML.match(/<h2[^>]*class="section-heading"[^>]*tabindex="-1"[^>]*>/g) || [];
    assert.equal(stepHeadingMatches.length, 5, 'All 5 step headings must have tabindex="-1"');

    assert.equal(doc.getElementById('progress-bar').getAttribute('aria-labelledby'), 'flash-heading');
    assert.equal(doc.getElementById('port-handoff-box').getAttribute('role'), 'status');
    assert.equal(doc.getElementById('port-handoff-box').getAttribute('aria-live'), 'polite');
    assert.equal(doc.getElementById('done-replug-alert').getAttribute('role'), 'alert');

    // Dynamic doc.title & aria-current="step" across all 5 steps
    await app.init();
    const indicators = doc.querySelectorAll('[data-step-indicator]');
    assert.equal(doc.title, initialTitle);
    assert.equal(indicators[0].getAttribute('aria-current'), 'step');

    app.setStep(3);
    assert.equal(doc.title, initialTitle);
    assert.equal(indicators[2].getAttribute('aria-current'), 'step');
    assert.equal(indicators[0].getAttribute('aria-current'), null);

    app.setStep(4);
    assert.equal(doc.title, 'Flashing - Open-MultiPAN');
    assert.equal(indicators[3].getAttribute('aria-current'), 'step');

    app.setStep(5);
    assert.equal(doc.title, 'Done - Open-MultiPAN');
    assert.equal(indicators[4].getAttribute('aria-current'), 'step');

    app.setStep(2);
    assert.equal(doc.title, initialTitle);
    assert.equal(indicators[1].getAttribute('aria-current'), 'step');
    assert.equal(indicators[4].getAttribute('aria-current'), null);
  });
});
