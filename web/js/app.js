// Open-MultiPAN Web Flasher UI controller (zero dependencies, ES modules).
// Connects index.html to zbt2_protocol.js, xmodem.js, and esp32_flasher.js.

import {
  ZBT2_USB_FILTERS,
  probeZbt2Port,
  enterMg24Bootloader,
  enterEsp32DownloadMode,
  verifySha256,
  sha256Hex,
  formatHaByIdPaths,
} from './zbt2_protocol.js';
import { createWebSerialIo, flashGeckoBootloader } from './xmodem.js';
import { flashEsp32S3 } from './esp32_flasher.js';

const MANIFEST_URL = './firmware/latest/manifest.json';

const ZBT2_RUNTIME_FILTER = ZBT2_USB_FILTERS[0]; // 303a:831a
const ZBT2_DOWNLOAD_FILTER = ZBT2_USB_FILTERS[1]; // 303a:0009

const state = {
  manifest: null,
  port: null,
  probe: null,
  isBusy: false,
  pendingEspJob: null,
  logLines: [],
  localFiles: {
    mg24Gbl: null, // { name, bytes }
    espMerged: null,
    espOtaData: null,
    espApp: null,
    revertGbl: null,
  },
};

const el = {
  releasePill: document.getElementById('release-pill'),
  repoLink: document.getElementById('repo-link'),
  browserFallback: document.getElementById('browser-fallback'),
  webserialControls: document.getElementById('webserial-controls'),

  step1: document.getElementById('step-1'),
  step2: document.getElementById('step-2'),
  step3: document.getElementById('step-3'),
  step4: document.getElementById('step-4'),

  btnConnect: document.getElementById('btn-connect'),
  btnReprobe: document.getElementById('btn-reprobe'),
  btnChangePort: document.getElementById('btn-change-port'),
  probeStatus: document.getElementById('probe-status'),
  deviceCard: document.getElementById('device-card'),
  deviceKindBadge: document.getElementById('device-kind-badge'),
  deviceTitle: document.getElementById('device-title'),
  deviceDetails: document.getElementById('device-details'),

  localFilesDetails: document.getElementById('local-files-details'),
  localFilesBadge: document.getElementById('local-files-badge'),
  localFilesHint: document.getElementById('local-files-hint'),
  fileMg24Gbl: document.getElementById('file-mg24-gbl'),
  fileMg24GblStatus: document.getElementById('file-mg24-gbl-status'),
  fileEspMerged: document.getElementById('file-esp-merged'),
  fileEspMergedStatus: document.getElementById('file-esp-merged-status'),
  fileEspOtaData: document.getElementById('file-esp-otadata'),
  fileEspOtaDataStatus: document.getElementById('file-esp-otadata-status'),
  fileEspApp: document.getElementById('file-esp-app'),
  fileEspAppStatus: document.getElementById('file-esp-app-status'),
  fileRevertGbl: document.getElementById('file-revert-gbl'),
  fileRevertGblStatus: document.getElementById('file-revert-gbl-status'),

  step2Subtitle: document.getElementById('step-2-subtitle'),
  cardInstall: document.getElementById('card-install'),
  cardUpgrade: document.getElementById('card-upgrade'),
  cardRevert: document.getElementById('card-revert'),
  badgeInstall: document.getElementById('badge-install'),
  badgeUpgrade: document.getElementById('badge-upgrade'),
  installWipeGuard: document.getElementById('install-wipe-guard'),
  chkConfirmWipe: document.getElementById('chk-confirm-wipe'),
  chkSkipMg24: document.getElementById('chk-skip-mg24'),
  upgradeStockNote: document.getElementById('upgrade-stock-note'),
  btnStartInstall: document.getElementById('btn-start-install'),
  btnStartUpgrade: document.getElementById('btn-start-upgrade'),
  btnStartRevert: document.getElementById('btn-start-revert'),

  flashHeading: document.getElementById('flash-heading'),
  flashStatusBanner: document.getElementById('flash-status-banner'),
  phaseVerify: document.getElementById('phase-verify'),
  phaseVerifyState: document.getElementById('phase-verify-state'),
  phaseVerifyDetail: document.getElementById('phase-verify-detail'),
  phaseMg24: document.getElementById('phase-mg24'),
  phaseMg24State: document.getElementById('phase-mg24-state'),
  phaseMg24Detail: document.getElementById('phase-mg24-detail'),
  phaseMg24Pct: document.getElementById('phase-mg24-pct'),
  progressMg24Bar: document.getElementById('progress-mg24-bar'),
  progressMg24Fill: document.getElementById('progress-mg24-fill'),
  portHandoffBox: document.getElementById('port-handoff-box'),
  btnSelectDownloadPort: document.getElementById('btn-select-download-port'),
  phaseEsp32: document.getElementById('phase-esp32'),
  phaseEsp32State: document.getElementById('phase-esp32-state'),
  phaseEsp32Detail: document.getElementById('phase-esp32-detail'),
  phaseEsp32Pct: document.getElementById('phase-esp32-pct'),
  progressEsp32Bar: document.getElementById('progress-esp32-bar'),
  progressEsp32Fill: document.getElementById('progress-esp32-fill'),
  flashErrorActions: document.getElementById('flash-error-actions'),
  btnBackToActions: document.getElementById('btn-back-to-actions'),
  techLogDetails: document.getElementById('tech-log-details'),
  techLog: document.getElementById('tech-log'),
  logCount: document.getElementById('log-count'),
  btnCopyLog: document.getElementById('btn-copy-log'),
  btnClearLog: document.getElementById('btn-clear-log'),

  doneHeading: document.getElementById('done-heading'),
  doneReplugAlert: document.getElementById('done-replug-alert'),
  doneLedNote: document.getElementById('done-led-note'),
  doneHaConfig: document.getElementById('done-ha-config'),
  doneRevertPanel: document.getElementById('done-revert-panel'),
  doneMac12: document.getElementById('done-mac12'),
  doneThreadPath: document.getElementById('done-thread-path'),
  doneZigbeePath: document.getElementById('done-zigbee-path'),
  snippetOtbr: document.getElementById('snippet-otbr'),
  snippetZha: document.getElementById('snippet-zha'),
  snippetZ2m: document.getElementById('snippet-z2m'),
  btnCopyThreadPath: document.getElementById('btn-copy-thread-path'),
  btnCopyZigbeePath: document.getElementById('btn-copy-zigbee-path'),
  btnCopyOtbr: document.getElementById('btn-copy-otbr'),
  btnCopyZha: document.getElementById('btn-copy-zha'),
  btnCopyZ2m: document.getElementById('btn-copy-z2m'),
  btnFlashAnother: document.getElementById('btn-flash-another'),
};

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function formatBytes(n) {
  if (!Number.isFinite(n)) {
    return '0 B';
  }
  if (n >= 1024 * 1024) {
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }
  if (n >= 1024) {
    return `${(n / 1024).toFixed(1)} KB`;
  }
  return `${n} B`;
}

function appendLog(msg) {
  const clean = String(msg || '').replace(/\r/g, '').trimEnd();
  if (!clean) {
    return;
  }
  const ts = new Date().toISOString().slice(11, 19);
  const line = `[${ts}] ${clean}`;
  state.logLines.push(line);
  el.techLog.textContent = state.logLines.join('\n');
  el.techLog.scrollTop = el.techLog.scrollHeight;
  el.logCount.textContent = `${state.logLines.length} line${state.logLines.length === 1 ? '' : 's'}`;
}

function clearLog() {
  state.logLines = [];
  el.techLog.textContent = '';
  el.logCount.textContent = '0 lines';
}

function setStepper(activeStep) {
  const items = document.querySelectorAll('[data-step-indicator]');
  for (const item of items) {
    const num = Number.parseInt(item.getAttribute('data-step-indicator'), 10);
    item.classList.toggle('is-active', num === activeStep);
    item.classList.toggle('is-done', num < activeStep);
  }
}

function setBanner(node, message, kind = 'info') {
  node.hidden = false;
  node.textContent = message;
  node.className = `status-banner status-banner--${kind}`;
}

function setPill(node, text, kind = 'muted') {
  node.textContent = text;
  node.className = `pill pill--${kind}`;
}

function setProgress(fillEl, barEl, pctEl, percent) {
  const clamped = Math.max(0, Math.min(100, Math.round(percent)));
  fillEl.style.width = `${clamped}%`;
  barEl.setAttribute('aria-valuenow', String(clamped));
  pctEl.textContent = `${clamped}%`;
}

async function copyText(text, buttonEl) {
  if (!text) {
    return;
  }
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const area = document.createElement('textarea');
    area.value = text;
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    document.execCommand('copy');
    area.remove();
  }
  if (buttonEl) {
    const prev = buttonEl.textContent;
    buttonEl.textContent = 'Copied!';
    setTimeout(() => {
      buttonEl.textContent = prev;
    }, 1400);
  }
}

function findManifestFile(preferredNames, suffixFallback = null) {
  const files = state.manifest?.files;
  if (!files || typeof files !== 'object') {
    return null;
  }
  for (const name of preferredNames) {
    if (files[name]) {
      return { name, ...files[name] };
    }
  }
  if (suffixFallback) {
    for (const [name, entry] of Object.entries(files)) {
      if (name.endsWith(suffixFallback)) {
        return { name, ...entry };
      }
    }
  }
  return null;
}

async function loadManifest() {
  try {
    const resp = await fetch(MANIFEST_URL, { cache: 'no-store' });
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    const data = await resp.json();
    if (data && data.repository) {
      el.repoLink.href = `https://github.com/${data.repository}`;
    }
    if (data && data.available && data.files && Object.keys(data.files).length > 0) {
      state.manifest = data;
      el.releasePill.textContent = `Release ${data.version || 'latest'} – SHA-256 verified`;
      el.releasePill.className = 'release-pill release-pill--ready';
      el.localFilesBadge.textContent = 'Optional';
      return;
    }
    throw new Error('No published release assets in manifest');
  } catch {
    state.manifest = null;
    el.releasePill.textContent = 'Offline / Local Files Mode';
    el.releasePill.className = 'release-pill release-pill--offline';
    el.localFilesDetails.open = true;
    setPill(el.localFilesBadge, 'Required for offline', 'amber');
    el.localFilesHint.textContent =
      'No online release bundle was found at ./firmware/latest/manifest.json. Select local .gbl and .bin files below to flash offline.';
  }
}

function updateActionCards() {
  const hasProbe = Boolean(state.probe) && !state.isBusy;
  el.step2.classList.toggle('is-locked', !hasProbe);
  el.step2.setAttribute('aria-disabled', hasProbe ? 'false' : 'true');

  el.cardInstall.classList.remove('is-recommended-cyan');
  el.cardUpgrade.classList.remove('is-recommended');
  el.installWipeGuard.hidden = true;
  el.upgradeStockNote.hidden = true;

  if (!state.probe) {
    el.step2Subtitle.textContent =
      'Connect and inspect your ZBT-2 in Step 1 to unlock the safest action for your stick.';
    el.btnStartInstall.disabled = true;
    el.btnStartUpgrade.disabled = true;
    el.btnStartRevert.disabled = true;
    return;
  }

  const isMultiPan = state.probe.isOpenMultiPan;
  const isStock = state.probe.isStock;

  if (isMultiPan) {
    el.step2Subtitle.textContent =
      'Open-MultiPAN detected! Safe Upgrade is highlighted below so your paired Zigbee devices stay intact.';
    el.cardUpgrade.classList.add('is-recommended');
    setPill(el.badgeUpgrade, 'Recommended – Keeps Zigbee Devices', 'emerald');
    setPill(el.badgeInstall, 'Factory Reset (Wipes NVS)', 'danger');
    el.installWipeGuard.hidden = false;
    el.btnStartInstall.disabled = state.isBusy || !el.chkConfirmWipe.checked;
    el.btnStartUpgrade.disabled = state.isBusy;
  } else if (isStock) {
    el.step2Subtitle.textContent =
      'Stock ZBT-2 detected! Choose Install Open-MultiPAN to perform the first-time setup.';
    el.cardInstall.classList.add('is-recommended-cyan');
    setPill(el.badgeInstall, 'Recommended for Stock ZBT-2', 'cyan');
    setPill(el.badgeUpgrade, 'Requires Open-MultiPAN', 'muted');
    el.upgradeStockNote.hidden = false;
    el.btnStartInstall.disabled = state.isBusy;
    el.btnStartUpgrade.disabled = true;
  } else {
    el.step2Subtitle.textContent =
      'ZBT-2 command mode responded with an unrecognized version string. Choose an action carefully.';
    setPill(el.badgeInstall, 'First-Time Setup', 'cyan');
    setPill(el.badgeUpgrade, 'Keeps Zigbee Devices', 'emerald');
    el.btnStartInstall.disabled = state.isBusy;
    el.btnStartUpgrade.disabled = state.isBusy;
  }

  el.btnStartRevert.disabled = state.isBusy;
}

function renderProbeResult(probe) {
  el.deviceCard.hidden = false;
  el.deviceDetails.innerHTML = '';

  if (probe.isOpenMultiPan) {
    setPill(el.deviceKindBadge, 'Open-MultiPAN Detected', 'emerald');
    el.deviceTitle.textContent = 'Connect ZBT-2 running Open-MultiPAN';
  } else if (probe.isStock) {
    setPill(el.deviceKindBadge, 'Stock ZBT-2 Detected', 'cyan');
    el.deviceTitle.textContent = 'Connect ZBT-2 running Stock Nabu Casa Firmware';
  } else {
    setPill(el.deviceKindBadge, 'ZBT-2 Detected', 'amber');
    el.deviceTitle.textContent = 'Connect ZBT-2 (Custom / Unknown Version)';
  }

  const rows = [
    ['Firmware', probe.isOpenMultiPan ? 'Open-MultiPAN' : probe.isStock ? 'Stock ZBT-2' : 'Unknown'],
    ['Version', probe.version || 'Not reported'],
  ];

  const t = probe.telemetry || {};
  if (typeof t.uptime_s === 'number') {
    rows.push(['Uptime', `${t.uptime_s} s`]);
  }
  if (typeof t.min_free_heap === 'number') {
    rows.push(['Min Free Heap', formatBytes(t.min_free_heap)]);
  }
  if (typeof t.nvs_writes === 'number') {
    rows.push(['NVS Writes', String(t.nvs_writes)]);
  }
  if (typeof t.uart_tx_drops === 'number') {
    rows.push(['UART TX Drops', String(t.uart_tx_drops)]);
  }
  if (typeof t.usb_tx_drops_if00 === 'number' || typeof t.usb_tx_drops_if02 === 'number') {
    rows.push(['USB TX Drops (if00 / if02)', `${t.usb_tx_drops_if00 ?? 0} / ${t.usb_tx_drops_if02 ?? 0}`]);
  }

  for (const [label, value] of rows) {
    const wrap = document.createElement('div');
    wrap.className = 'kv-item';
    const dt = document.createElement('dt');
    dt.textContent = label;
    const dd = document.createElement('dd');
    dd.textContent = value;
    wrap.append(dt, dd);
    el.deviceDetails.appendChild(wrap);
  }
}

async function inspectSelectedPort(port) {
  state.isBusy = true;
  state.probe = null;
  el.chkConfirmWipe.checked = false;
  el.deviceCard.hidden = true;
  el.btnConnect.disabled = true;
  el.btnReprobe.disabled = true;
  setBanner(el.probeStatus, 'Probing ZBT-2 via 150 -> 300 -> 1200 baud-knock...', 'info');
  updateActionCards();

  try {
    const result = await probeZbt2Port(port);
    state.port = port;
    state.probe = result;
    el.btnReprobe.hidden = false;
    setBanner(
      el.probeStatus,
      result.isOpenMultiPan
        ? 'Connected to ZBT-2 control port (if00). Open-MultiPAN detected – Safe Upgrade is ready below.'
        : 'Connected to ZBT-2 control port (if00). Ready for Step 2.',
      'success'
    );
    renderProbeResult(result);
    setStepper(2);
  } catch (err) {
    state.probe = null;
    if (err && err.code === 'WRONG_PORT') {
      setBanner(
        el.probeStatus,
        'Wrong ZBT-2 serial port selected (likely if02 Zigbee port). Click "Connect ZBT-2 (303a:831a)" again and pick the OTHER ZBT-2 port (if00 Thread/Control).',
        'warning'
      );
    } else {
      setBanner(
        el.probeStatus,
        `Could not inspect ZBT-2: ${err?.message || err}. Make sure no other app (OTBR, ZHA, Zigbee2MQTT) is using the port.`,
        'error'
      );
    }
    setStepper(1);
  } finally {
    state.isBusy = false;
    el.btnConnect.disabled = false;
    el.btnReprobe.disabled = false;
    updateActionCards();
  }
}

async function handleConnectClick() {
  if (!('serial' in navigator)) {
    return;
  }
  try {
    const port = await navigator.serial.requestPort({
      filters: [ZBT2_RUNTIME_FILTER],
    });
    await inspectSelectedPort(port);
  } catch (err) {
    if (err && (err.name === 'NotFoundError' || err.name === 'AbortError')) {
      setBanner(el.probeStatus, 'Port selection cancelled. Click Connect when ready.', 'info');
      return;
    }
    setBanner(el.probeStatus, `WebSerial error: ${err?.message || err}`, 'error');
  }
}

async function fetchAndVerifyAsset(localEntry, manifestCandidates, suffixFallback, label) {
  if (localEntry) {
    const digest = await sha256Hex(localEntry.bytes);
    appendLog(`Using local ${label}: ${localEntry.name} (${formatBytes(localEntry.bytes.length)}, sha256=${digest.slice(0, 12)}...)`);
    return localEntry.bytes;
  }

  const entry = findManifestFile(manifestCandidates, suffixFallback);
  if (!entry) {
    throw new Error(
      `Missing ${label}. No online release asset found and no local file selected in Step 1.`
    );
  }

  const url = entry.path.startsWith('./') || entry.path.startsWith('/') ? entry.path : `./${entry.path}`;
  appendLog(`Fetching ${label} (${entry.name})...`);
  const resp = await fetch(url, { cache: 'no-store' });
  if (!resp.ok) {
    throw new Error(`Failed to download ${entry.name} (HTTP ${resp.status})`);
  }
  const bytes = new Uint8Array(await resp.arrayBuffer());
  const verified = await verifySha256(bytes, entry.sha256);
  appendLog(`Verified ${entry.name} (${formatBytes(bytes.length)}, sha256=${verified.sha256.slice(0, 12)}...)`);
  return bytes;
}

function resetProgressUi(headingText) {
  el.step3.hidden = false;
  el.step4.hidden = true;
  el.flashHeading.textContent = headingText;
  el.portHandoffBox.hidden = true;
  el.flashErrorActions.hidden = true;
  el.phaseVerify.hidden = false;
  el.phaseMg24.hidden = false;
  el.phaseEsp32.hidden = false;

  setPill(el.phaseVerifyState, 'Running', 'cyan');
  el.phaseVerifyDetail.textContent = 'Downloading and checking WebCrypto SHA-256 digests...';

  setPill(el.phaseMg24State, 'Pending', 'muted');
  el.phaseMg24Detail.textContent = 'Waiting for firmware verification...';
  setProgress(el.progressMg24Fill, el.progressMg24Bar, el.phaseMg24Pct, 0);

  setPill(el.phaseEsp32State, 'Pending', 'muted');
  el.phaseEsp32Detail.textContent = 'Waiting for Phase 1...';
  setProgress(el.progressEsp32Fill, el.progressEsp32Bar, el.phaseEsp32Pct, 0);

  clearLog();
  setStepper(3);
  el.step3.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

async function runMg24Phase(gblBytes) {
  setPill(el.phaseMg24State, 'Flashing', 'cyan');
  el.phaseMg24Detail.textContent = 'Entering EFR32MG24 Gecko Bootloader (150 -> 300 -> 1200 + bz)...';
  appendLog('Entering MG24 Gecko Bootloader...');

  const port = await enterMg24Bootloader(state.port);
  const io = createWebSerialIo(port);
  try {
    const result = await flashGeckoBootloader(io, gblBytes, (p) => {
      setProgress(el.progressMg24Fill, el.progressMg24Bar, el.phaseMg24Pct, p.percent);
      if (p.phase === 'handshake') {
        el.phaseMg24Detail.textContent = 'Handshaking with Gecko Bootloader (BL >)...';
      } else if (p.phase === 'transfer') {
        el.phaseMg24Detail.textContent = `Sending XMODEM-CRC block ${p.block}/${p.totalBlocks} (${formatBytes(p.bytesSent)} / ${formatBytes(p.totalBytes)})`;
      } else if (p.phase === 'finalizing') {
        el.phaseMg24Detail.textContent = 'Finalizing XMODEM transfer and booting MG24 app...';
      } else if (p.phase === 'done') {
        el.phaseMg24Detail.textContent = `Flashed ${p.totalBlocks} blocks (${formatBytes(p.totalBytes)}). MG24 booted.`;
      }
    });
    appendLog(`MG24 flash complete: ${result.blocksSent} blocks (${formatBytes(result.bytesSent)}).`);
  } finally {
    await io.release();
    try {
      await port.close();
    } catch {
      // Ignore already-closed port
    }
  }

  setProgress(el.progressMg24Fill, el.progressMg24Bar, el.phaseMg24Pct, 100);
  setPill(el.phaseMg24State, 'Done', 'emerald');
  await sleep(350);
}

async function startFlashWorkflow(mode) {
  if (!state.port || state.isBusy) {
    return;
  }
  if (mode === 'factory' && state.probe?.isOpenMultiPan && !el.chkConfirmWipe.checked) {
    return;
  }

  const skipMg24 = mode === 'upgrade' && el.chkSkipMg24.checked;
  const heading =
    mode === 'factory'
      ? 'Installing Open-MultiPAN (First Time)'
      : mode === 'upgrade'
        ? 'Upgrading Open-MultiPAN Safely'
        : 'Reverting ZBT-2 to Stock';

  state.isBusy = true;
  state.pendingEspJob = null;
  updateActionCards();
  resetProgressUi(heading);
  setBanner(el.flashStatusBanner, 'Verifying firmware images before touching your ZBT-2...', 'info');

  try {
    let mg24Bytes = null;
    let espImages = null;

    if (mode === 'revert') {
      if (state.localFiles.revertGbl) {
        const digest = await sha256Hex(state.localFiles.revertGbl.bytes);
        mg24Bytes = state.localFiles.revertGbl.bytes;
        appendLog(
          `Loaded local stock MG24 .gbl: ${state.localFiles.revertGbl.name} (${formatBytes(mg24Bytes.length)}, sha256=${digest.slice(0, 12)}...)`
        );
        setPill(el.phaseVerifyState, 'Verified', 'emerald');
        el.phaseVerifyDetail.textContent = `Local stock MG24 image ready (${formatBytes(mg24Bytes.length)}).`;
      } else {
        setPill(el.phaseVerifyState, 'Skipped', 'muted');
        el.phaseVerifyDetail.textContent = 'No local stock MG24 .gbl selected; entering ESP32-S3 download mode directly.';
      }
    } else {
      if (!skipMg24) {
        mg24Bytes = await fetchAndVerifyAsset(
          state.localFiles.mg24Gbl,
          ['open_multipan_zbt2.gbl'],
          '.gbl',
          'MG24 firmware (.gbl)'
        );
      }

      if (mode === 'factory') {
        const mergedBin = await fetchAndVerifyAsset(
          state.localFiles.espMerged,
          ['zbt2_multipan_bridge_ncp_merged.bin'],
          null,
          'ESP32-S3 merged image (0x0)'
        );
        espImages = { mergedBin };
      } else {
        const otaDataBin = await fetchAndVerifyAsset(
          state.localFiles.espOtaData,
          ['zbt2_multipan_bridge_ncp_ota_data_initial.bin', 'ota_data_initial.bin'],
          'ota_data_initial.bin',
          'ESP32-S3 ota_data_initial (0x29000)'
        );
        const appBin = await fetchAndVerifyAsset(
          state.localFiles.espApp,
          ['zbt2_multipan_bridge_ncp.bin'],
          null,
          'ESP32-S3 app binary (0x30000)'
        );
        espImages = { otaDataBin, appBin };
      }

      setPill(el.phaseVerifyState, 'SHA-256 Verified', 'emerald');
      el.phaseVerifyDetail.textContent = 'All firmware images passed WebCrypto SHA-256 verification.';
    }

    // Phase 1: MG24 (if needed)
    if (mg24Bytes) {
      setBanner(el.flashStatusBanner, 'Phase 1 of 2: Flashing EFR32MG24 radio over XMODEM-CRC...', 'info');
      await runMg24Phase(mg24Bytes);
    } else {
      setPill(el.phaseMg24State, 'Skipped', 'muted');
      el.phaseMg24Detail.textContent =
        mode === 'revert'
          ? 'Skipped (no stock MG24 .gbl selected).'
          : 'Skipped by user (MG24 already up to date).';
      setProgress(el.progressMg24Fill, el.progressMg24Bar, el.phaseMg24Pct, 100);
    }

    // Reboot ESP32-S3 into ROM Download Mode (303a:0009)
    setBanner(
      el.flashStatusBanner,
      'Rebooting ESP32-S3 into USB-OTG ROM Download Mode (303a:0009)...',
      'info'
    );
    appendLog('Sending 150 -> 300 -> 1200 + "be" to enter ESP32-S3 ROM Download Mode...');
    await enterEsp32DownloadMode(state.port);
    appendLog('ESP32-S3 entered ROM Download Mode (USB PID changed to 303a:0009).');

    if (mode === 'revert') {
      el.phaseEsp32.hidden = true;
      setBanner(
        el.flashStatusBanner,
        'ZBT-2 is now in ESP32-S3 ROM Download Mode (303a:0009).',
        'success'
      );
      showRevertDone();
      state.isBusy = false;
      updateActionCards();
      return;
    }

    // Pause for mandatory WebSerial user gesture to open 303a:0009
    state.pendingEspJob = { mode, images: espImages };
    setPill(el.phaseEsp32State, 'Awaiting Port', 'amber');
    el.phaseEsp32Detail.textContent = 'Click "Select ZBT-2 Download Port (303a:0009)" above to flash ESP32-S3.';
    el.portHandoffBox.hidden = false;
    el.btnSelectDownloadPort.disabled = false;
    setBanner(
      el.flashStatusBanner,
      'Phase 1 complete! Click "Select ZBT-2 Download Port (303a:0009)" to run Phase 2.',
      'warning'
    );
  } catch (err) {
    appendLog(`ERROR: ${err?.message || err}`);
    setBanner(el.flashStatusBanner, `Flashing stopped: ${err?.message || err}`, 'error');
    if (el.phaseVerifyState.textContent === 'Running') {
      setPill(el.phaseVerifyState, 'Failed', 'danger');
    } else if (el.phaseMg24State.textContent === 'Flashing') {
      setPill(el.phaseMg24State, 'Failed', 'danger');
    } else {
      setPill(el.phaseEsp32State, 'Failed', 'danger');
    }
    el.flashErrorActions.hidden = false;
    el.techLogDetails.open = true;
    state.isBusy = false;
    state.pendingEspJob = null;
    updateActionCards();
  }
}

async function handleSelectDownloadPort() {
  if (!state.pendingEspJob) {
    return;
  }

  let downloadPort = null;
  try {
    downloadPort = await navigator.serial.requestPort({
      filters: [ZBT2_DOWNLOAD_FILTER],
    });
  } catch (err) {
    if (err && (err.name === 'NotFoundError' || err.name === 'AbortError')) {
      setBanner(
        el.flashStatusBanner,
        'Download port picker cancelled. Click "Select ZBT-2 Download Port (303a:0009)" to continue Phase 2.',
        'warning'
      );
      return;
    }
    appendLog(`ERROR selecting 303a:0009 port: ${err?.message || err}`);
    setBanner(el.flashStatusBanner, `Could not open download port: ${err?.message || err}`, 'error');
    return;
  }

  const job = state.pendingEspJob;
  el.btnSelectDownloadPort.disabled = true;
  el.portHandoffBox.hidden = true;
  setPill(el.phaseEsp32State, 'Flashing', 'cyan');
  el.phaseEsp32Detail.textContent = 'Connecting to ESP32-S3 ROM bootloader via esptool-js...';
  setBanner(el.flashStatusBanner, 'Phase 2 of 2: Flashing ESP32-S3 firmware...', 'info');
  appendLog(`Starting ESP32-S3 flash (mode=${job.mode})...`);

  const segSizes =
    job.mode === 'factory'
      ? [job.images.mergedBin.length]
      : [job.images.otaDataBin.length, job.images.appBin.length];
  const totalEspBytes = segSizes.reduce((a, b) => a + b, 0);

  try {
    const result = await flashEsp32S3(downloadPort, job.mode, job.images, {
      onLog: (line) => appendLog(`[esptool] ${line}`),
      onProgress: ({ fileIndex, written, total }) => {
        let completedBefore = 0;
        for (let i = 0; i < fileIndex && i < segSizes.length; i += 1) {
          completedBefore += segSizes[i];
        }
        const segFrac = total > 0 ? Math.min(1, written / total) : 1;
        const overallWritten = completedBefore + segFrac * (segSizes[fileIndex] || 0);
        const overallPct = totalEspBytes > 0 ? Math.min(100, (overallWritten / totalEspBytes) * 100) : 100;
        setProgress(el.progressEsp32Fill, el.progressEsp32Bar, el.phaseEsp32Pct, overallPct);
        const segLabel =
          job.mode === 'factory'
            ? '0x0 merged image'
            : fileIndex === 0
              ? '0x29000 ota_data'
              : '0x30000 app firmware';
        el.phaseEsp32Detail.textContent = `Writing ${segLabel}: ${formatBytes(written)} / ${formatBytes(total)}`;
      },
    });

    setProgress(el.progressEsp32Fill, el.progressEsp32Bar, el.phaseEsp32Pct, 100);
    setPill(el.phaseEsp32State, 'Done', 'emerald');
    el.phaseEsp32Detail.textContent = `Flashed ${result.segmentsWritten} segment${result.segmentsWritten === 1 ? '' : 's'} (MAC ${result.mac12}).`;
    appendLog(`ESP32-S3 flash complete! MAC=${result.mac12}, needsManualReplug=${result.needsManualReplug}`);

    setBanner(el.flashStatusBanner, 'Flashing complete!', 'success');
    state.pendingEspJob = null;
    state.isBusy = false;
    showFlashDone(result);
  } catch (err) {
    appendLog(`ERROR during ESP32-S3 flash: ${err?.message || err}`);
    setPill(el.phaseEsp32State, 'Failed', 'danger');
    el.phaseEsp32Detail.textContent = `Error: ${err?.message || err}`;
    setBanner(
      el.flashStatusBanner,
      `ESP32-S3 flashing failed: ${err?.message || err}. You can retry selecting the 303a:0009 port.`,
      'error'
    );
    el.portHandoffBox.hidden = false;
    el.btnSelectDownloadPort.disabled = false;
    el.flashErrorActions.hidden = false;
    el.techLogDetails.open = true;
  }
}

function showFlashDone(result) {
  const ha = formatHaByIdPaths(result.mac12);

  el.doneHeading.textContent = 'Done! Your Open-MultiPAN ZBT-2 Is Ready';
  el.doneReplugAlert.hidden = !result.needsManualReplug;
  el.doneLedNote.hidden = false;
  el.doneHaConfig.hidden = false;
  el.doneRevertPanel.hidden = true;

  el.doneMac12.textContent = ha.mac12;
  el.doneThreadPath.textContent = ha.threadById;
  el.doneZigbeePath.textContent = ha.zigbeeById;
  el.snippetOtbr.textContent = ha.otbrSnippet;
  el.snippetZha.textContent = ha.zhaSnippet;
  el.snippetZ2m.textContent = ha.z2mSnippet;

  el.btnCopyThreadPath.onclick = () => copyText(ha.threadById, el.btnCopyThreadPath);
  el.btnCopyZigbeePath.onclick = () => copyText(ha.zigbeeById, el.btnCopyZigbeePath);
  el.btnCopyOtbr.onclick = () => copyText(ha.otbrSnippet, el.btnCopyOtbr);
  el.btnCopyZha.onclick = () => copyText(ha.zhaSnippet, el.btnCopyZha);
  el.btnCopyZ2m.onclick = () => copyText(ha.z2mSnippet, el.btnCopyZ2m);

  el.step4.hidden = false;
  setStepper(4);
  el.step4.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function showRevertDone() {
  el.doneHeading.textContent = 'Ready to Restore Stock ZBT-2 Firmware';
  el.doneReplugAlert.hidden = true;
  el.doneLedNote.hidden = true;
  el.doneHaConfig.hidden = true;
  el.doneRevertPanel.hidden = false;
  el.step4.hidden = false;
  setStepper(4);
  el.step4.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function bindLocalFileInput(inputEl, statusEl, key, defaultText) {
  inputEl.addEventListener('change', async () => {
    const file = inputEl.files && inputEl.files[0];
    if (!file) {
      state.localFiles[key] = null;
      statusEl.textContent = defaultText;
      statusEl.classList.remove('file-status--loaded');
      return;
    }
    const bytes = new Uint8Array(await file.arrayBuffer());
    state.localFiles[key] = { name: file.name, bytes };
    statusEl.textContent = `Loaded ${file.name} (${formatBytes(bytes.length)})`;
    statusEl.classList.add('file-status--loaded');
  });
}

function resetWizard() {
  state.port = null;
  state.probe = null;
  state.isBusy = false;
  state.pendingEspJob = null;
  el.deviceCard.hidden = true;
  el.probeStatus.hidden = true;
  el.btnReprobe.hidden = true;
  el.step3.hidden = true;
  el.step4.hidden = true;
  el.chkConfirmWipe.checked = false;
  setStepper(1);
  updateActionCards();
  el.step1.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function init() {
  // Generic copy buttons (e.g. CLI fallback commands)
  for (const btn of document.querySelectorAll('[data-copy-text]')) {
    btn.addEventListener('click', () => {
      copyText(btn.getAttribute('data-copy-text'), btn);
    });
  }

  // Browser WebSerial support check
  const hasWebSerial = typeof navigator !== 'undefined' && 'serial' in navigator;
  if (!hasWebSerial) {
    el.browserFallback.hidden = false;
    el.webserialControls.hidden = true;
    el.step2.hidden = true;
  }

  // Bind local file pickers
  bindLocalFileInput(el.fileMg24Gbl, el.fileMg24GblStatus, 'mg24Gbl', 'Using online release');
  bindLocalFileInput(el.fileEspMerged, el.fileEspMergedStatus, 'espMerged', 'Using online release');
  bindLocalFileInput(el.fileEspOtaData, el.fileEspOtaDataStatus, 'espOtaData', 'Using online release');
  bindLocalFileInput(el.fileEspApp, el.fileEspAppStatus, 'espApp', 'Using online release');
  bindLocalFileInput(
    el.fileRevertGbl,
    el.fileRevertGblStatus,
    'revertGbl',
    'Skipped (enter download mode directly)'
  );

  // Bind controls
  el.btnConnect.addEventListener('click', handleConnectClick);
  el.btnChangePort.addEventListener('click', handleConnectClick);
  el.btnReprobe.addEventListener('click', () => {
    if (state.port) {
      inspectSelectedPort(state.port);
    }
  });

  el.chkConfirmWipe.addEventListener('change', updateActionCards);
  el.btnStartInstall.addEventListener('click', () => startFlashWorkflow('factory'));
  el.btnStartUpgrade.addEventListener('click', () => startFlashWorkflow('upgrade'));
  el.btnStartRevert.addEventListener('click', () => startFlashWorkflow('revert'));
  el.btnSelectDownloadPort.addEventListener('click', handleSelectDownloadPort);

  el.btnBackToActions.addEventListener('click', () => {
    state.isBusy = false;
    state.pendingEspJob = null;
    el.step3.hidden = true;
    setStepper(2);
    updateActionCards();
    el.step2.scrollIntoView({ behavior: 'smooth', block: 'start' });
  });

  el.btnCopyLog.addEventListener('click', () => {
    copyText(state.logLines.join('\n'), el.btnCopyLog);
  });
  el.btnClearLog.addEventListener('click', clearLog);
  el.btnFlashAnother.addEventListener('click', resetWizard);

  updateActionCards();
  loadManifest();
}

init();
