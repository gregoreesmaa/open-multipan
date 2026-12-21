// SPDX-License-Identifier: MIT OR Apache-2.0
// Open-MultiPAN Web Flasher UI controller (zero dependencies, ES modules).
// Connects index.html to zbt2_protocol.js, xmodem.js, and esp32_flasher.js.

import * as defaultProtocol from './zbt2_protocol.js';
import * as defaultXmodem from './xmodem.js';
import * as defaultEsp32 from './esp32_flasher.js';

const MANIFEST_URL = './firmware/latest/manifest.json';
const REPO_SLUG_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const ASSET_PATH_RE = /^firmware\/latest\/[A-Za-z0-9._-]+$/;

const STEP = Object.freeze({
  PREPARE: 1,
  CONNECT: 2,
  CHOOSE: 3,
  FLASH: 4,
  DONE: 5,
});

function defaultSleep(ms) {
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

/**
 * Create a testable flasher app instance with injectable browser & protocol dependencies.
 *
 * @param {{
 *   doc?: Document,
 *   nav?: Navigator,
 *   win?: Window,
 *   fetchImpl?: typeof fetch,
 *   protocol?: typeof defaultProtocol,
 *   xmodem?: typeof defaultXmodem,
 *   esp32?: typeof defaultEsp32,
 *   sleepFn?: (ms: number) => Promise<void>,
 * }} [deps]
 */
export function createFlasherApp(deps = {}) {
  const doc = deps.doc ?? (typeof document !== 'undefined' ? document : null);
  const nav = deps.nav ?? (typeof navigator !== 'undefined' ? navigator : null);
  const win = deps.win ?? (typeof window !== 'undefined' ? window : null);
  const fetchImpl =
    deps.fetchImpl ?? (typeof fetch !== 'undefined' ? fetch.bind(globalThis) : null);
  const protocol = deps.protocol ?? defaultProtocol;
  const xmodem = deps.xmodem ?? defaultXmodem;
  const esp32 = deps.esp32 ?? defaultEsp32;
  const sleepFn = deps.sleepFn ?? defaultSleep;

  const downloadFilter = protocol.ZBT2_USB_FILTERS[1]; // 303a:0009
  const defaultTitle =
    doc && typeof doc.title === 'string' && doc.title
      ? doc.title
      : 'Open-MultiPAN Web Flasher - Connect ZBT-2';

  const state = {
    step: STEP.PREPARE,
    manifest: null,
    port: null,
    probe: null,
    isBusy: false,
    pendingEspJob: null,
    mg24Interrupted: false,
    lastFlashErrorWasDisconnect: false,
    logLines: [],
    localFiles: {
      mg24Gbl: null, // { name, bytes }
      espMerged: null,
      espOtaData: null,
      espApp: null,
      revertGbl: null,
    },
  };

  function byId(id) {
    return doc ? doc.getElementById(id) : null;
  }

  let el = {};

  function bindElements() {
    el = {
      releaseMeta: byId('release-meta'),
      repoLink: byId('repo-link'),
      wizardSteps: byId('wizard-steps'),
      browserFallback: byId('browser-fallback'),

      step1: byId('step-1'),
      step2: byId('step-2'),
      step3: byId('step-3'),
      step4: byId('step-4'),
      step5: byId('step-5'),

      btnPrepareContinue: byId('btn-prepare-continue'),
      btnPrepareSkip: byId('btn-prepare-skip'),
      btnConnect: byId('btn-connect'),
      btnConnectBack: byId('btn-connect-back'),
      probeStatus: byId('probe-status'),

      localFilesDetails: byId('local-files-details'),
      localFilesHint: byId('local-files-hint'),
      fileMg24Gbl: byId('file-mg24-gbl'),
      fileMg24GblStatus: byId('file-mg24-gbl-status'),
      fileEspMerged: byId('file-esp-merged'),
      fileEspMergedStatus: byId('file-esp-merged-status'),
      fileEspOtaData: byId('file-esp-otadata'),
      fileEspOtaDataStatus: byId('file-esp-otadata-status'),
      fileEspApp: byId('file-esp-app'),
      fileEspAppStatus: byId('file-esp-app-status'),
      fileRevertGbl: byId('file-revert-gbl'),
      fileRevertGblStatus: byId('file-revert-gbl-status'),

      detectedLine: byId('detected-line'),
      radioFactory: byId('radio-factory'),
      radioUpgrade: byId('radio-upgrade'),
      radioRevert: byId('radio-revert'),
      installWipeGuard: byId('install-wipe-guard'),
      installWipeText: byId('install-wipe-text'),
      chkConfirmWipe: byId('chk-confirm-wipe'),
      upgradeStockNote: byId('upgrade-stock-note'),
      upgradeOptions: byId('upgrade-options'),
      upgradeDownloadNote: byId('upgrade-download-note'),
      chkSkipMg24: byId('chk-skip-mg24'),
      revertOptions: byId('revert-options'),
      offlineMissingNote: byId('offline-missing-note'),
      btnOfflineGoConnect: byId('btn-offline-go-connect'),
      btnStart: byId('btn-start'),
      btnDisconnect: byId('btn-disconnect'),

      flashHeading: byId('flash-heading'),
      progressBar: byId('progress-bar'),
      progressFill: byId('progress-fill'),
      progressPct: byId('progress-pct'),
      flashStatus: byId('flash-status'),
      portHandoffBox: byId('port-handoff-box'),
      btnSelectDownloadPort: byId('btn-select-download-port'),
      btnHandoffReset: byId('btn-handoff-reset'),
      flashErrorActions: byId('flash-error-actions'),
      btnBackToActions: byId('btn-back-to-actions'),
      techLogDetails: byId('tech-log-details'),
      techLog: byId('tech-log'),
      logCount: byId('log-count'),
      btnCopyLog: byId('btn-copy-log'),

      doneHeading: byId('done-heading'),
      doneReplugAlert: byId('done-replug-alert'),
      doneHaConfig: byId('done-ha-config'),
      doneRollback: byId('done-rollback'),
      btnRollbackReconnect: byId('btn-rollback-reconnect'),
      doneRevertPanel: byId('done-revert-panel'),
      doneRevertStatus: byId('done-revert-status'),
      doneThreadPath: byId('done-thread-path'),
      doneZigbeePath: byId('done-zigbee-path'),
      snippetOtbr: byId('snippet-otbr'),
      snippetZha: byId('snippet-zha'),
      snippetZ2m: byId('snippet-z2m'),
      btnCopyThreadPath: byId('btn-copy-thread-path'),
      btnCopyZigbeePath: byId('btn-copy-zigbee-path'),
      btnCopyOtbr: byId('btn-copy-otbr'),
      btnCopyZha: byId('btn-copy-zha'),
      btnCopyZ2m: byId('btn-copy-z2m'),
      btnFlashAnother: byId('btn-flash-another'),
    };
  }

  function appendLog(msg) {
    const clean = String(msg || '').replace(/\r/g, '').trimEnd();
    if (!clean) {
      return;
    }
    const ts = new Date().toISOString().slice(11, 19);
    state.logLines.push(`[${ts}] ${clean}`);
    if (el.techLog) {
      el.techLog.textContent = state.logLines.join('\n');
      el.techLog.scrollTop = el.techLog.scrollHeight;
    }
    if (el.logCount) {
      el.logCount.textContent = `${state.logLines.length} line${state.logLines.length === 1 ? '' : 's'}`;
    }
  }

  function clearLog() {
    state.logLines = [];
    if (el.techLog) {
      el.techLog.textContent = '';
    }
    if (el.logCount) {
      el.logCount.textContent = '0 lines';
    }
  }

  function setStep(activeStep) {
    state.step = activeStep;
    const steps = [el.step1, el.step2, el.step3, el.step4, el.step5];
    for (let i = 0; i < steps.length; i += 1) {
      if (steps[i]) {
        steps[i].hidden = i + 1 !== activeStep;
      }
    }
    if (doc && typeof doc.querySelectorAll === 'function') {
      const items = doc.querySelectorAll('[data-step-indicator]');
      for (const item of items) {
        const num = Number.parseInt(item.getAttribute('data-step-indicator'), 10);
        const isActive = num === activeStep;
        item.classList.toggle('is-active', isActive);
        item.classList.toggle('is-done', num < activeStep);
        if (isActive) {
          item.setAttribute('aria-current', 'step');
        } else {
          item.removeAttribute?.('aria-current');
        }
      }
    }
    if (doc) {
      if (activeStep === STEP.FLASH) {
        doc.title = 'Flashing - Open-MultiPAN';
      } else if (activeStep === STEP.DONE) {
        doc.title = 'Done - Open-MultiPAN';
      } else {
        doc.title = defaultTitle;
      }
    }
    const activeSection = steps[activeStep - 1];
    activeSection?.querySelector?.('.section-heading')?.focus?.({ preventScroll: true });
    win?.scrollTo?.(0, 0);
  }

  function setProbeStatus(message, kind = 'info') {
    if (!el.probeStatus) {
      return;
    }
    if (!message) {
      el.probeStatus.hidden = true;
      el.probeStatus.textContent = '';
      el.probeStatus.className = 'status-note';
      return;
    }
    el.probeStatus.hidden = false;
    el.probeStatus.textContent = message;
    el.probeStatus.className =
      kind === 'warning'
        ? 'status-note is-warning'
        : kind === 'error'
          ? 'status-note is-error'
          : 'status-note';
  }

  function setFlashStatus(message, isError = false) {
    if (!el.flashStatus) {
      return;
    }
    el.flashStatus.textContent = message;
    el.flashStatus.classList.toggle('is-error', Boolean(isError));
  }

  function setProgress(percent) {
    const clamped = Math.max(0, Math.min(100, Math.round(percent)));
    if (el.progressFill) {
      el.progressFill.style.width = `${clamped}%`;
    }
    if (el.progressBar) {
      el.progressBar.setAttribute('aria-valuenow', String(clamped));
    }
    if (el.progressPct) {
      el.progressPct.textContent = `${clamped}%`;
    }
  }

  const copyOriginalLabels = new WeakMap();
  const copyResetTimers = new WeakMap();

  async function copyText(text, buttonEl) {
    if (!text) {
      return;
    }
    let copied = false;
    try {
      if (nav?.clipboard?.writeText) {
        await nav.clipboard.writeText(text);
        copied = true;
      } else if (doc?.createElement && doc?.body) {
        const area = doc.createElement('textarea');
        area.value = text;
        area.style.position = 'fixed';
        area.style.opacity = '0';
        doc.body.appendChild(area);
        area.select();
        copied = Boolean(doc.execCommand?.('copy'));
        area.remove();
      }
    } catch {
      // Ignore clipboard permission errors
    }
    if (copied && buttonEl) {
      if (!copyOriginalLabels.has(buttonEl)) {
        copyOriginalLabels.set(buttonEl, buttonEl.textContent);
      }
      const prevTimer = copyResetTimers.get(buttonEl);
      if (prevTimer !== undefined) {
        clearTimeout(prevTimer);
      }
      const origLabel = copyOriginalLabels.get(buttonEl);
      buttonEl.textContent = 'Copied';
      const timerId = setTimeout(() => {
        buttonEl.textContent = origLabel;
        copyResetTimers.delete(buttonEl);
      }, 1200);
      copyResetTimers.set(buttonEl, timerId);
    }
  }

  function findManifestFile(preferredNames, suffixFallback = null) {
    const files = state.manifest?.files;
    if (!files || typeof files !== 'object') {
      return null;
    }
    for (const name of preferredNames) {
      if (Object.hasOwn(files, name) && files[name]) {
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
    if (!fetchImpl) {
      state.manifest = null;
      if (el.releaseMeta) {
        el.releaseMeta.textContent = 'Offline mode';
      }
      if (el.localFilesDetails) {
        el.localFilesDetails.open = true;
      }
      updateChooseUi();
      return null;
    }

    try {
      const resp = await fetchImpl(MANIFEST_URL, { cache: 'no-store' });
      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status}`);
      }
      const data = await resp.json();
      if (
        typeof data?.repository === 'string' &&
        REPO_SLUG_RE.test(data.repository) &&
        el.repoLink
      ) {
        el.repoLink.href = `https://github.com/${data.repository}`;
      }
      if (data?.available && data.files && Object.keys(data.files).length > 0) {
        state.manifest = data;
        if (el.releaseMeta) {
          el.releaseMeta.textContent = `Release ${data.version || 'latest'}`;
        }
        return data;
      }
      throw new Error('No published release assets in manifest');
    } catch {
      state.manifest = null;
      if (el.releaseMeta) {
        el.releaseMeta.textContent = 'Offline mode';
      }
      if (el.localFilesDetails) {
        el.localFilesDetails.open = true;
      }
      if (el.localFilesHint) {
        el.localFilesHint.textContent =
          'No online release found. Pick custom .gbl and .bin files.';
      }
      return null;
    } finally {
      updateChooseUi();
    }
  }

  function getSelectedAction() {
    if (el.radioUpgrade?.checked) {
      return 'upgrade';
    }
    if (el.radioRevert?.checked) {
      return 'revert';
    }
    return 'factory';
  }

  function updateChooseUi() {
    if (!state.probe) {
      if (el.offlineMissingNote) {
        el.offlineMissingNote.hidden = true;
      }
      if (el.btnStart) {
        el.btnStart.disabled = true;
      }
      return;
    }

    const isMultiPan = Boolean(state.probe.isOpenMultiPan);
    const isStock = Boolean(state.probe.isStock);
    const isPassthrough = Boolean(state.probe.isPassthrough);
    const isDownloadMode = Boolean(state.probe.isDownloadMode);
    const upgradeBlocked = !isDownloadMode && (!isMultiPan || isPassthrough);

    if (el.detectedLine) {
      if (isDownloadMode) {
        el.detectedLine.textContent = `Detected: ${state.probe.label || 'ESP32-S3 Download Mode (303a:0009)'}`;
      } else if (isMultiPan) {
        const rawVer = state.probe.version ? String(state.probe.version).trim() : '';
        const isBareProtocolInt = /^\d+$/.test(rawVer);
        if (rawVer && !isBareProtocolInt) {
          const variantSuffix = isPassthrough ? ' [passthrough]' : '';
          el.detectedLine.textContent = `Detected: Open-MultiPAN (${rawVer})${variantSuffix}`;
        } else if (state.probe.variant === 'ncp') {
          el.detectedLine.textContent = 'Detected: Open-MultiPAN (Onboard NCP)';
        } else if (state.probe.variant === 'passthrough') {
          el.detectedLine.textContent = 'Detected: Open-MultiPAN (Passthrough)';
        } else {
          el.detectedLine.textContent = 'Detected: Open-MultiPAN';
        }
      } else if (isStock) {
        const ver = state.probe.version ? ` (${state.probe.version})` : '';
        el.detectedLine.textContent = `Detected: Stock Connect ZBT-2${ver}`;
      } else {
        const ver = state.probe.version ? ` (${state.probe.version})` : '';
        el.detectedLine.textContent = `Detected: Connect ZBT-2${ver}`;
      }
    }

    if (el.radioUpgrade) {
      el.radioUpgrade.disabled = upgradeBlocked;
    }
    if (el.upgradeStockNote) {
      el.upgradeStockNote.hidden = !upgradeBlocked;
      if (isPassthrough) {
        el.upgradeStockNote.textContent = 'Passthrough build requires Install (0x0) to switch to Onboard NCP.';
      } else {
        el.upgradeStockNote.textContent = 'Requires Open-MultiPAN.';
      }
    }
    if (el.radioRevert) {
      el.radioRevert.disabled = isDownloadMode;
    }
    if (el.chkSkipMg24) {
      if (isDownloadMode) {
        el.chkSkipMg24.checked = true;
        el.chkSkipMg24.disabled = true;
      } else if (state.mg24Interrupted) {
        el.chkSkipMg24.checked = false;
        el.chkSkipMg24.disabled = true;
      } else {
        el.chkSkipMg24.disabled = false;
      }
    }

    const selected = getSelectedAction();
    const needsWipeConfirm = !isStock;

    if (el.installWipeGuard) {
      el.installWipeGuard.hidden = !(needsWipeConfirm && selected === 'factory');
    }
    if (el.installWipeText) {
      el.installWipeText.textContent = isDownloadMode
        ? 'If this stick already ran Open-MultiPAN, Install erases paired Zigbee devices (0x9000 NVS). Choose Upgrade to keep them.'
        : 'Erases paired Zigbee devices (0x9000 NVS).';
    }
    if (el.upgradeOptions) {
      el.upgradeOptions.hidden = selected !== 'upgrade';
    }
    if (el.upgradeDownloadNote) {
      el.upgradeDownloadNote.hidden = !(isDownloadMode && selected === 'upgrade');
    }
    if (el.revertOptions) {
      el.revertOptions.hidden = selected !== 'revert' || isDownloadMode;
    }

    const wipeBlocked = selected === 'factory' && needsWipeConfirm && !el.chkConfirmWipe?.checked;
    const stockUpgradeBlocked = selected === 'upgrade' && upgradeBlocked;
    const revertBlocked = selected === 'revert' && isDownloadMode;
    const needMg24 =
      !isDownloadMode &&
      (selected === 'factory' || (selected === 'upgrade' && !el.chkSkipMg24?.checked));
    const offlineMissing =
      !state.manifest &&
      ((selected === 'factory' &&
        ((needMg24 && !state.localFiles.mg24Gbl) || !state.localFiles.espMerged)) ||
        (selected === 'upgrade' &&
          ((needMg24 && !state.localFiles.mg24Gbl) ||
            !state.localFiles.espOtaData ||
            !state.localFiles.espApp)));
    if (el.offlineMissingNote) {
      el.offlineMissingNote.hidden = !offlineMissing;
    }
    if (el.btnStart) {
      el.btnStart.disabled =
        state.isBusy || wipeBlocked || stockUpgradeBlocked || revertBlocked || offlineMissing;
    }
  }

  async function inspectSelectedPort(port) {
    state.isBusy = true;
    state.probe = null;
    if (el.chkConfirmWipe) {
      el.chkConfirmWipe.checked = false;
    }
    if (el.chkSkipMg24) {
      el.chkSkipMg24.checked = false;
    }
    if (el.btnConnect) {
      el.btnConnect.disabled = true;
    }
    if (el.btnConnectBack) {
      el.btnConnectBack.disabled = true;
    }
    setProbeStatus('Checking...', 'info');

    try {
      const result = await protocol.probeZbt2Port(port);
      state.port = port;
      state.probe = result;
      setProbeStatus('', 'info');

      if (result.isOpenMultiPan && !result.isPassthrough) {
        if (el.radioUpgrade) {
          el.radioUpgrade.checked = true;
        }
      } else if (el.radioFactory) {
        el.radioFactory.checked = true;
      }

      updateChooseUi();
      setStep(STEP.CHOOSE);
      return result;
    } catch (err) {
      state.probe = null;
      if (err && err.code === 'WRONG_PORT') {
        setProbeStatus(
          'Wrong port (if02, Zigbee). Click Connect and pick the first / lower-numbered ZBT-2 port (if00, Thread/Control).',
          'warning'
        );
      } else {
        setProbeStatus(
          `Probe failed: ${err?.message || err}. Stop OTBR, ZHA, or Z2M if using this port (on Linux, also check dialout permissions and ModemManager).`,
          'error'
        );
      }
      setStep(STEP.CONNECT);
      return null;
    } finally {
      state.isBusy = false;
      if (el.btnConnect) {
        el.btnConnect.disabled = false;
      }
      if (el.btnConnectBack) {
        el.btnConnectBack.disabled = false;
      }
      updateChooseUi();
    }
  }

  async function handleConnectClick() {
    if (state.isBusy || !nav || !('serial' in nav)) {
      return null;
    }
    state.isBusy = true;
    if (el.btnConnect) {
      el.btnConnect.disabled = true;
    }
    if (el.btnConnectBack) {
      el.btnConnectBack.disabled = true;
    }
    let port = null;
    try {
      port = await nav.serial.requestPort({
        filters: protocol.ZBT2_USB_FILTERS,
      });
    } catch (err) {
      state.isBusy = false;
      if (el.btnConnect) {
        el.btnConnect.disabled = false;
      }
      if (el.btnConnectBack) {
        el.btnConnectBack.disabled = false;
      }
      if (err && (err.name === 'NotFoundError' || err.name === 'AbortError')) {
        setProbeStatus('Cancelled.', 'info');
        return null;
      }
      setProbeStatus(`WebSerial error: ${err?.message || err}`, 'error');
      return null;
    }

    const portInfo = port?.getInfo?.();
    if (portInfo?.usbVendorId === 0x303a && portInfo?.usbProductId === 0x0009) {
      state.port = port;
      state.probe = {
        isDownloadMode: true,
        isOpenMultiPan: false,
        isStock: false,
        isPassthrough: false,
        label: 'ESP32-S3 Download Mode (303a:0009)',
      };
      if (el.chkConfirmWipe) {
        el.chkConfirmWipe.checked = false;
      }
      if (el.chkSkipMg24) {
        el.chkSkipMg24.checked = true;
      }
      if (el.radioFactory) {
        el.radioFactory.checked = true;
      }
      setProbeStatus('', 'info');
      state.isBusy = false;
      if (el.btnConnect) {
        el.btnConnect.disabled = false;
      }
      if (el.btnConnectBack) {
        el.btnConnectBack.disabled = false;
      }
      updateChooseUi();
      setStep(STEP.CHOOSE);
      return state.probe;
    }

    return await inspectSelectedPort(port);
  }

  async function fetchAndVerifyAsset(localEntry, manifestCandidates, suffixFallback, label) {
    if (localEntry) {
      const digest = await protocol.sha256Hex(localEntry.bytes);
      appendLog(
        `Using custom ${label}: ${localEntry.name} (${formatBytes(localEntry.bytes.length)}, sha256=${digest.slice(0, 12)}...)`
      );
      return localEntry.bytes;
    }

    const entry = findManifestFile(manifestCandidates, suffixFallback);
    if (!entry) {
      throw new Error(
        `Missing ${label}. No online release asset found and no custom file selected.`
      );
    }

    if (!fetchImpl) {
      throw new Error(`Cannot fetch ${entry.name}: fetch API unavailable`);
    }

    if (typeof entry.path !== 'string' || !ASSET_PATH_RE.test(entry.path)) {
      throw new Error(`Invalid manifest asset path for ${entry.name}`);
    }

    const url = `./${entry.path}`;
    appendLog(`Fetching ${label} (${entry.name})...`);
    const resp = await fetchImpl(url, { cache: 'no-store' });
    if (!resp.ok) {
      throw new Error(`Failed to download ${entry.name} (HTTP ${resp.status})`);
    }
    const bytes = new Uint8Array(await resp.arrayBuffer());
    const verified = await protocol.verifySha256(bytes, entry.sha256);
    appendLog(
      `Verified ${entry.name} (${formatBytes(bytes.length)}, sha256=${verified.sha256.slice(0, 12)}...)`
    );
    return bytes;
  }

  async function runMg24Phase(gblBytes, progressScale = 50) {
    setFlashStatus('Entering MG24 bootloader...');
    appendLog('Entering MG24 Gecko Bootloader (150 -> 300 -> 1200 + bz)...');

    const port = await protocol.enterMg24Bootloader(state.port);
    let io = null;
    try {
      io = xmodem.createWebSerialIo(port);
      const result = await xmodem.flashGeckoBootloader(io, gblBytes, (p) => {
        const scaled = (Math.max(0, Math.min(100, p.percent)) / 100) * progressScale;
        setProgress(scaled);
        if (p.phase === 'handshake') {
          setFlashStatus('Handshaking MG24...');
        } else if (p.phase === 'transfer') {
          setFlashStatus(
            `Flashing MG24 (${p.block}/${p.totalBlocks})...`
          );
        } else if (p.phase === 'finalizing') {
          setFlashStatus('Booting MG24...');
        }
      });
      state.mg24Interrupted = false;
      appendLog(`MG24 flash complete: ${result.blocksSent} blocks (${formatBytes(result.bytesSent)}).`);
    } catch (err) {
      state.mg24Interrupted = true;
      if (el.chkSkipMg24) {
        el.chkSkipMg24.checked = false;
      }
      throw new Error(
        `MG24 radio flash interrupted (${err?.message || err}). Do not skip MG24 on retry; unplug and replug your ZBT-2 if it does not respond.`
      );
    } finally {
      await io?.release?.();
      try {
        await port.close();
      } catch {
        // Ignore already-closed port
      }
    }

    setProgress(progressScale);
    await sleepFn(350);
  }

  async function runEsp32Flash(downloadPort, job, { showHandoffOnError = true } = {}) {
    setFlashStatus('Connecting to ESP32-S3...');
    appendLog(`Starting ESP32-S3 flash (mode=${job.mode})...`);

    const segSizes =
      job.mode === 'factory'
        ? [job.images.mergedBin.length]
        : [job.images.otaDataBin.length, job.images.appBin.length];
    const totalEspBytes = segSizes.reduce((a, b) => a + b, 0);
    const base = job.espProgressBase || 0;
    const span = 100 - base;

    try {
      const result = await esp32.flashEsp32S3(downloadPort, job.mode, job.images, {
        onLog: (line) => appendLog(`[esptool] ${line}`),
        onProgress: ({ fileIndex, written, total }) => {
          let completedBefore = 0;
          for (let i = 0; i < fileIndex && i < segSizes.length; i += 1) {
            completedBefore += segSizes[i];
          }
          const segFrac = total > 0 ? Math.min(1, written / total) : 1;
          const overallWritten = completedBefore + segFrac * (segSizes[fileIndex] || 0);
          const espFrac = totalEspBytes > 0 ? Math.min(1, overallWritten / totalEspBytes) : 1;
          setProgress(base + espFrac * span);

          const segLabel =
            job.mode === 'factory'
              ? '0x0 merged'
              : fileIndex === 0
                ? '0x29000 ota_data'
                : '0x30000 app';
          setFlashStatus(`Writing ${segLabel} (${formatBytes(written)} / ${formatBytes(total)})...`);
        },
      });

      setProgress(100);
      setFlashStatus('Done.');
      appendLog(
        `ESP32-S3 flash complete: segments=${result.segmentsWritten}, MAC=${result.mac12}, needsManualReplug=${result.needsManualReplug}`
      );
      state.pendingEspJob = null;
      state.isBusy = false;
      showFlashDone(result);
      return result;
    } catch (err) {
      appendLog(`ERROR during ESP32-S3 flash: ${err?.message || err}`);
      setFlashStatus(`Flash failed: ${err?.message || err}`, true);
      if (showHandoffOnError) {
        if (el.portHandoffBox) {
          el.portHandoffBox.hidden = false;
        }
        if (el.btnSelectDownloadPort) {
          el.btnSelectDownloadPort.disabled = false;
          el.btnSelectDownloadPort.focus?.();
        }
      } else {
        state.isBusy = false;
        state.pendingEspJob = null;
        updateChooseUi();
      }
      if (el.flashErrorActions) {
        el.flashErrorActions.hidden = false;
      }
      if (el.techLogDetails) {
        el.techLogDetails.open = true;
      }
      try {
        await downloadPort?.close?.();
      } catch {
        // Ignore already-closed port
      }
      return null;
    }
  }

  async function startFlashWorkflow(modeArg) {
    const mode = modeArg || getSelectedAction();
    if (!state.port || state.isBusy) {
      return false;
    }
    // Safety interlock: refuse factory wipe on non-Stock sticks unless explicitly confirmed
    if (mode === 'factory' && !state.probe?.isStock && !el.chkConfirmWipe?.checked) {
      return false;
    }
    // Safety interlock: refuse safe upgrade unless Open-MultiPAN NCP (or direct 303a:0009 recovery)
    if (mode === 'upgrade' && !state.probe?.isDownloadMode && (!state.probe?.isOpenMultiPan || state.probe?.isPassthrough)) {
      return false;
    }
    // Safety interlock: refuse revert when already in download mode (use Install/Upgrade or manual esptool)
    if (mode === 'revert' && state.probe?.isDownloadMode) {
      return false;
    }

    const isDownloadMode = Boolean(state.probe?.isDownloadMode);
    const skipMg24 = isDownloadMode || (mode === 'upgrade' && Boolean(el.chkSkipMg24?.checked));
    const heading =
      mode === 'factory'
        ? 'Installing'
        : mode === 'upgrade'
          ? 'Upgrading'
          : 'Reverting';

    state.isBusy = true;
    state.pendingEspJob = null;
    state.lastFlashErrorWasDisconnect = false;
    updateChooseUi();

    clearLog();
    if (el.flashHeading) {
      el.flashHeading.textContent = heading;
    }
    if (el.portHandoffBox) {
      el.portHandoffBox.hidden = true;
    }
    if (el.flashErrorActions) {
      el.flashErrorActions.hidden = true;
    }
    if (el.techLogDetails) {
      el.techLogDetails.open = false;
    }
    setProgress(0);
    setFlashStatus('Verifying SHA-256...');
    setStep(STEP.FLASH);

    try {
      let mg24Bytes = null;
      let espImages = null;

      if (mode === 'revert') {
        if (state.localFiles.revertGbl) {
          const digest = await protocol.sha256Hex(state.localFiles.revertGbl.bytes);
          mg24Bytes = state.localFiles.revertGbl.bytes;
          appendLog(
            `Loaded stock MG24 .gbl: ${state.localFiles.revertGbl.name} (${formatBytes(mg24Bytes.length)}, sha256=${digest.slice(0, 12)}...)`
          );
        } else {
          appendLog('No stock MG24 .gbl selected; entering download mode directly.');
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
      }

      // Direct ESP32-S3 recovery when connected directly in ROM Download Mode (303a:0009)
      if (isDownloadMode) {
        appendLog('Connected in ESP32-S3 ROM Download Mode (303a:0009); skipping MG24 and flashing ESP32-S3 directly.');
        const res = await runEsp32Flash(
          state.port,
          { mode, images: espImages, espProgressBase: 0 },
          { showHandoffOnError: false }
        );
        return Boolean(res);
      }

      // Phase 1: MG24 (if needed)
      if (mg24Bytes) {
        await runMg24Phase(mg24Bytes, mode === 'revert' ? 90 : 50);
      } else if (mode !== 'revert') {
        appendLog('Skipped MG24 radio flash.');
      }

      // Reboot ESP32-S3 into ROM Download Mode (303a:0009)
      setFlashStatus('Entering download mode...');
      appendLog('Sending 150 -> 300 -> 1200 + "be" to enter ESP32-S3 ROM Download Mode...');
      await protocol.enterEsp32DownloadMode(state.port);
      appendLog('ESP32-S3 entered ROM Download Mode (303a:0009).');

      if (mode === 'revert') {
        setProgress(100);
        setFlashStatus('In download mode (303a:0009).');
        state.isBusy = false;
        showRevertDone(Boolean(mg24Bytes));
        return true;
      }

      const espProgressBase = mg24Bytes ? 50 : 0;
      state.pendingEspJob = { mode, images: espImages, espProgressBase };
      setFlashStatus('Select download port (303a:0009)...');
      if (el.portHandoffBox) {
        el.portHandoffBox.hidden = false;
      }
      if (el.btnSelectDownloadPort) {
        el.btnSelectDownloadPort.disabled = false;
        el.btnSelectDownloadPort.focus?.();
      }
      return true;
    } catch (err) {
      const msg = String(err?.message || err || '');
      if (
        err?.name === 'NetworkError' ||
        /device has been lost|disconnected|stream closed/i.test(msg)
      ) {
        state.lastFlashErrorWasDisconnect = true;
      }
      appendLog(`ERROR: ${msg}`);
      setFlashStatus(`Stopped: ${msg}`, true);
      if (el.flashErrorActions) {
        el.flashErrorActions.hidden = false;
      }
      if (el.techLogDetails) {
        el.techLogDetails.open = true;
      }
      state.isBusy = false;
      state.pendingEspJob = null;
      updateChooseUi();
      return false;
    }
  }

  async function handleSelectDownloadPort() {
    if (!state.pendingEspJob || !nav || !('serial' in nav) || el.btnSelectDownloadPort?.disabled) {
      return null;
    }

    if (el.btnSelectDownloadPort) {
      el.btnSelectDownloadPort.disabled = true;
    }

    let downloadPort = null;
    try {
      downloadPort = await nav.serial.requestPort({
        filters: [downloadFilter],
      });
    } catch (err) {
      if (el.btnSelectDownloadPort) {
        el.btnSelectDownloadPort.disabled = false;
      }
      if (el.flashErrorActions) {
        el.flashErrorActions.hidden = false;
      }
      if (err && (err.name === 'NotFoundError' || err.name === 'AbortError')) {
        setFlashStatus('Cancelled. Click "Select download port" to continue.');
        return null;
      }
      appendLog(`ERROR selecting 303a:0009 port: ${err?.message || err}`);
      setFlashStatus(`Download port error: ${err?.message || err}`, true);
      return null;
    }

    const job = state.pendingEspJob;
    if (el.portHandoffBox) {
      el.portHandoffBox.hidden = true;
    }
    if (el.flashErrorActions) {
      el.flashErrorActions.hidden = true;
    }
    return await runEsp32Flash(downloadPort, job, { showHandoffOnError: true });
  }

  function showFlashDone(result) {
    const ha = protocol.formatHaByIdPaths(result.mac12);

    if (el.doneHeading) {
      el.doneHeading.textContent = 'Done';
    }
    if (el.doneReplugAlert) {
      el.doneReplugAlert.hidden = !result.needsManualReplug;
    }
    if (el.doneHaConfig) {
      el.doneHaConfig.hidden = false;
    }
    if (el.doneRollback) {
      el.doneRollback.hidden = false;
    }
    if (el.doneRevertPanel) {
      el.doneRevertPanel.hidden = true;
    }
    if (el.doneThreadPath) {
      el.doneThreadPath.textContent = ha.threadById;
    }
    if (el.doneZigbeePath) {
      el.doneZigbeePath.textContent = ha.zigbeeById;
    }
    if (el.snippetOtbr) {
      el.snippetOtbr.textContent = ha.otbrSnippet;
    }
    if (el.snippetZha) {
      el.snippetZha.textContent = ha.zhaSnippet;
    }
    if (el.snippetZ2m) {
      el.snippetZ2m.textContent = ha.z2mSnippet;
    }

    if (el.btnCopyThreadPath) {
      el.btnCopyThreadPath.onclick = () => copyText(ha.threadById, el.btnCopyThreadPath);
    }
    if (el.btnCopyZigbeePath) {
      el.btnCopyZigbeePath.onclick = () => copyText(ha.zigbeeById, el.btnCopyZigbeePath);
    }
    if (el.btnCopyOtbr) {
      el.btnCopyOtbr.onclick = () => copyText(ha.otbrSnippet, el.btnCopyOtbr);
    }
    if (el.btnCopyZha) {
      el.btnCopyZha.onclick = () => copyText(ha.zhaSnippet, el.btnCopyZha);
    }
    if (el.btnCopyZ2m) {
      el.btnCopyZ2m.onclick = () => copyText(ha.z2mSnippet, el.btnCopyZ2m);
    }

    setStep(STEP.DONE);
  }

  function showRevertDone(flashedStockMg24 = false) {
    if (el.doneHeading) {
      el.doneHeading.textContent = 'Ready to revert';
    }
    if (el.doneReplugAlert) {
      el.doneReplugAlert.hidden = true;
    }
    if (el.doneHaConfig) {
      el.doneHaConfig.hidden = true;
    }
    if (el.doneRollback) {
      el.doneRollback.hidden = true;
    }
    if (el.doneRevertPanel) {
      el.doneRevertPanel.hidden = false;
    }
    if (el.doneRevertStatus) {
      el.doneRevertStatus.textContent = flashedStockMg24
        ? 'Stock MG24 firmware was flashed. Finish by flashing the stock ESP32-S3 binary below while in download mode (303a:0009).'
        : 'No firmware was changed. Your stick is only in download mode (303a:0009) – unplug and replug anytime to exit, or flash the stock ESP32-S3 binary below.';
    }
    setStep(STEP.DONE);
  }

  function bindLocalFileInput(inputEl, statusEl, key, defaultText, validator = null) {
    if (!inputEl) {
      return;
    }
    inputEl.addEventListener('change', async () => {
      const file = inputEl.files && inputEl.files[0];
      if (!file) {
        state.localFiles[key] = null;
        if (statusEl) {
          statusEl.textContent = defaultText;
          statusEl.classList.remove('is-error');
        }
        updateChooseUi();
        return;
      }
      const bytes = new Uint8Array(await file.arrayBuffer());
      if (typeof validator === 'function') {
        try {
          validator(bytes);
        } catch (err) {
          state.localFiles[key] = null;
          inputEl.value = '';
          if (statusEl) {
            statusEl.textContent = `Invalid: ${err?.message || err}`;
            statusEl.classList.add('is-error');
          }
          updateChooseUi();
          return;
        }
      }
      state.localFiles[key] = { name: file.name, bytes };
      if (statusEl) {
        statusEl.textContent = `${file.name} (${formatBytes(bytes.length)})`;
        statusEl.classList.remove('is-error');
      }
      updateChooseUi();
    });
  }

  async function resetWizard(
    targetStep = STEP.CONNECT,
    { statusMessage = '', statusKind = 'info' } = {}
  ) {
    const prevPort = state.port;
    state.port = null;
    state.probe = null;
    state.isBusy = false;
    state.pendingEspJob = null;
    state.mg24Interrupted = false;
    state.lastFlashErrorWasDisconnect = false;
    state.localFiles = {
      mg24Gbl: null,
      espMerged: null,
      espOtaData: null,
      espApp: null,
      revertGbl: null,
    };
    const fileControls = [
      [el.fileMg24Gbl, el.fileMg24GblStatus, 'Auto'],
      [el.fileEspMerged, el.fileEspMergedStatus, 'Auto'],
      [el.fileEspOtaData, el.fileEspOtaDataStatus, 'Auto'],
      [el.fileEspApp, el.fileEspAppStatus, 'Auto'],
      [el.fileRevertGbl, el.fileRevertGblStatus, 'Skipped'],
    ];
    for (const [inputEl, statusEl, label] of fileControls) {
      if (inputEl) {
        inputEl.value = '';
      }
      if (statusEl) {
        statusEl.textContent = label;
        statusEl.classList.remove('is-error');
      }
    }
    if (el.chkConfirmWipe) {
      el.chkConfirmWipe.checked = false;
    }
    if (el.chkSkipMg24) {
      el.chkSkipMg24.checked = false;
    }
    setProbeStatus(statusMessage, statusKind);
    setStep(targetStep);
    updateChooseUi();
    try {
      await prevPort?.close?.();
    } catch {
      // Ignore already-closed port
    }
  }

  function init() {
    bindElements();

    if (doc && typeof doc.querySelectorAll === 'function') {
      for (const btn of doc.querySelectorAll('[data-copy-text]')) {
        btn.addEventListener('click', () => {
          copyText(btn.getAttribute('data-copy-text'), btn);
        });
      }
    }

    const hasWebSerial = Boolean(nav && 'serial' in nav);
    if (!hasWebSerial) {
      if (el.browserFallback) {
        el.browserFallback.hidden = false;
      }
      if (el.wizardSteps) {
        el.wizardSteps.hidden = true;
      }
      for (const s of [el.step1, el.step2, el.step3, el.step4, el.step5]) {
        if (s) {
          s.hidden = true;
        }
      }
    } else {
      if (el.wizardSteps) {
        el.wizardSteps.hidden = false;
      }
      setStep(STEP.PREPARE);
    }

    bindLocalFileInput(
      el.fileMg24Gbl,
      el.fileMg24GblStatus,
      'mg24Gbl',
      'Auto',
      xmodem.validateGblImage
    );
    bindLocalFileInput(
      el.fileEspMerged,
      el.fileEspMergedStatus,
      'espMerged',
      'Auto',
      esp32.validateEsp32MergedImage
    );
    bindLocalFileInput(
      el.fileEspOtaData,
      el.fileEspOtaDataStatus,
      'espOtaData',
      'Auto',
      esp32.validateEsp32OtaData
    );
    bindLocalFileInput(
      el.fileEspApp,
      el.fileEspAppStatus,
      'espApp',
      'Auto',
      esp32.validateEsp32AppImage
    );
    bindLocalFileInput(
      el.fileRevertGbl,
      el.fileRevertGblStatus,
      'revertGbl',
      'Skipped',
      xmodem.validateGblImage
    );

    el.btnPrepareContinue?.addEventListener('click', () => setStep(STEP.CONNECT));
    el.btnPrepareSkip?.addEventListener('click', () => setStep(STEP.CONNECT));
    el.btnConnect?.addEventListener('click', handleConnectClick);
    el.btnConnectBack?.addEventListener('click', () => {
      if (state.isBusy) {
        return;
      }
      setProbeStatus('', 'info');
      setStep(STEP.PREPARE);
    });
    el.radioFactory?.addEventListener('change', updateChooseUi);
    el.radioUpgrade?.addEventListener('change', updateChooseUi);
    el.radioRevert?.addEventListener('change', updateChooseUi);
    el.chkConfirmWipe?.addEventListener('change', updateChooseUi);
    el.chkSkipMg24?.addEventListener('change', updateChooseUi);
    el.btnOfflineGoConnect?.addEventListener('click', () => {
      if (el.localFilesDetails) {
        el.localFilesDetails.open = true;
      }
      setStep(STEP.CONNECT);
    });
    el.btnStart?.addEventListener('click', () => startFlashWorkflow());
    el.btnDisconnect?.addEventListener('click', () => resetWizard(STEP.CONNECT));
    el.btnSelectDownloadPort?.addEventListener('click', handleSelectDownloadPort);
    el.btnHandoffReset?.addEventListener('click', () => resetWizard(STEP.CONNECT));

    el.btnBackToActions?.addEventListener('click', () => {
      if (state.pendingEspJob || state.probe?.isDownloadMode || state.lastFlashErrorWasDisconnect) {
        resetWizard(STEP.CONNECT);
        return;
      }
      state.isBusy = false;
      state.pendingEspJob = null;
      setStep(STEP.CHOOSE);
      updateChooseUi();
    });

    win?.addEventListener?.('beforeunload', (e) => {
      if (state.step === STEP.FLASH && (state.isBusy || Boolean(state.pendingEspJob))) {
        e.preventDefault();
        e.returnValue = '';
      }
    });

    nav?.serial?.addEventListener?.('disconnect', (e) => {
      if (e?.target === state.port && !state.isBusy && state.step === STEP.CHOOSE) {
        resetWizard(STEP.CONNECT, {
          statusMessage: 'ZBT-2 disconnected. Plug it back in and click Connect.',
          statusKind: 'warning',
        });
      }
    });

    el.btnCopyLog?.addEventListener('click', () => {
      copyText(state.logLines.join('\n'), el.btnCopyLog);
    });
    el.btnRollbackReconnect?.addEventListener('click', () => resetWizard(STEP.CONNECT));
    el.btnFlashAnother?.addEventListener('click', () => resetWizard(STEP.CONNECT));

    updateChooseUi();
    return loadManifest();
  }

  return {
    init,
    state,
    loadManifest,
    handleConnectClick,
    inspectSelectedPort,
    startFlashWorkflow,
    handleSelectDownloadPort,
    resetWizard,
    getSelectedAction,
    setStep,
    updateChooseUi,
  };
}

if (typeof document !== 'undefined') {
  createFlasherApp().init();
}
