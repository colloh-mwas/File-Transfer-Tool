import encodeQR from 'qr';
import {
  PLAINTEXT_CHUNK_SIZE,
  HEADER_SIZE,
  GCM_TAG_BYTES,
  generateSessionKeyBytes,
  bytesToBase64Url,
  base64UrlToBytes,
  importRootKeyMaterial,
  computeKeyFingerprint,
  generateRoomId,
} from './crypto.js';
import {
  HIGH_WATER_MARK,
  BLOB_WARN_BYTES,
  buildSavePickerOptions,
  sanitizeDisplayName,
  formatBytes,
  formatSpeed,
  formatDuration,
  formatEta,
  supportsSaveFilePicker,
  detectLocalProfile,
} from './protocol.js';
import { WebRTCSession, buildIceServers } from './webrtc.js';
import { TransferEngine, triggerBlobDownload } from './transfer.js';

const STORAGE = {
  ORIGIN_OVERRIDE: 'cipherdrop:qrOriginOverride',
  DISPLAY_NAME: 'cipherdrop:displayName',
  SOUND_MUTED: 'cipherdrop:soundMuted',
  AUTO_ACCEPT: 'cipherdrop:autoAccept',
  TURN_CONFIG: 'cipherdrop:turnConfig',
};

const MAX_WIRE_FRAME = HEADER_SIZE + PLAINTEXT_CHUNK_SIZE + GCM_TAG_BYTES;
const FINISHED_STATUSES = new Set(['verified', 'declined', 'cancelled', 'error']);
const BASE_TITLE = 'CipherDrop — Zero-Server Encrypted File Drop';

const el = {
  peersBtn: document.getElementById('peersBtn'),
  peersDot: document.getElementById('peersDot'),
  peersCountText: document.getElementById('peersCountText'),
  peersPopover: document.getElementById('peersPopover'),
  popoverRoomSub: document.getElementById('popoverRoomSub'),
  peersPopoverClose: document.getElementById('peersPopoverClose'),
  displayNameForm: document.getElementById('displayNameForm'),
  displayNameInput: document.getElementById('displayNameInput'),
  saveNameBtn: document.getElementById('saveNameBtn'),
  peersList: document.getElementById('peersList'),

  connBadge: document.getElementById('connBadge'),
  connText: document.getElementById('connText'),
  soundToggleBtn: document.getElementById('soundToggleBtn'),
  soundIcon: document.getElementById('soundIcon'),
  reconnectBtn: document.getElementById('reconnectBtn'),
  newSessionBtn: document.getElementById('newSessionBtn'),

  globalBanner: document.getElementById('globalBanner'),
  globalBannerText: document.getElementById('globalBannerText'),
  globalBannerClose: document.getElementById('globalBannerClose'),

  incomingAlertBar: document.getElementById('incomingAlertBar'),
  incomingAlertText: document.getElementById('incomingAlertText'),
  reviewOfferBtn: document.getElementById('reviewOfferBtn'),

  roleChip: document.getElementById('roleChip'),
  qrBox: document.getElementById('qrBox'),
  localhostWarn: document.getElementById('localhostWarn'),
  originOverrideForm: document.getElementById('originOverrideForm'),
  originOverrideInput: document.getElementById('originOverrideInput'),
  roomIdVal: document.getElementById('roomIdVal'),
  keyPrintVal: document.getElementById('keyPrintVal'),
  epochVal: document.getElementById('epochVal'),
  copyLinkBtn: document.getElementById('copyLinkBtn'),
  toggleJoinBtn: document.getElementById('toggleJoinBtn'),
  pasteJoinForm: document.getElementById('pasteJoinForm'),
  pasteJoinInput: document.getElementById('pasteJoinInput'),

  saveModeChip: document.getElementById('saveModeChip'),
  autoAcceptToggle: document.getElementById('autoAcceptToggle'),
  enableNotifBtn: document.getElementById('enableNotifBtn'),
  notifStatusText: document.getElementById('notifStatusText'),

  hudIcePath: document.getElementById('hudIcePath'),
  hudRtt: document.getElementById('hudRtt'),
  hudFrames: document.getElementById('hudFrames'),
  hudAuthFail: document.getElementById('hudAuthFail'),
  hudSctp: document.getElementById('hudSctp'),
  hudWireBytes: document.getElementById('hudWireBytes'),
  hudBufferText: document.getElementById('hudBufferText'),
  hudBufferFill: document.getElementById('hudBufferFill'),

  turnForm: document.getElementById('turnForm'),
  turnUrlInput: document.getElementById('turnUrlInput'),
  turnUserInput: document.getElementById('turnUserInput'),
  turnCredInput: document.getElementById('turnCredInput'),
  clearTurnBtn: document.getElementById('clearTurnBtn'),

  dropZone: document.getElementById('dropZone'),
  fileInput: document.getElementById('fileInput'),
  dropTitle: document.getElementById('dropTitle'),
  dropSub: document.getElementById('dropSub'),
  browseBtn: document.getElementById('browseBtn'),

  transfersSection: document.getElementById('transfersSection'),
  pendingBadge: document.getElementById('pendingBadge'),
  transferCount: document.getElementById('transferCount'),
  clearDoneBtn: document.getElementById('clearDoneBtn'),
  transfersEmpty: document.getElementById('transfersEmpty'),
  transferList: document.getElementById('transferList'),

  toastLayer: document.getElementById('toastLayer'),
};

const deviceInfo = detectLocalProfile();
const localProfile = {
  ...deviceInfo,
  name: deviceInfo.fallbackName,
  peerId: '',
  role: '—',
};

let activeSession = null;
let activeEngine = null;
let activeRoomId = '';
let activeKeyFragment = '';
let activeRootKeyMaterial = null;
let remotePeer = null;
let signalingPeerCount = 1;
let telemetryTimer = null;
let maxMessageSize = null;
let titleFlashTimer = null;
let titleFlashToggle = false;
let wakeLockSentinel = null;
let audioCtx = null;
let soundMuted = false;
let autoAccept = false;

const transfers = new Map();
const cardElements = new Map();

function readStore(key) {
  try {
    return localStorage.getItem(key) || '';
  } catch {
    return '';
  }
}

function writeStore(key, val) {
  try {
    if (val) localStorage.setItem(key, val);
    else localStorage.removeItem(key);
  } catch {
    // Ignore storage errors in private browsing.
  }
}

function readTurnConfig() {
  try {
    const raw = readStore(STORAGE.TURN_CONFIG);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

/* Audio chime & toast alerts */
function unlockAudio() {
  try {
    const Ctor = window.AudioContext || window.webkitAudioContext;
    if (!Ctor) return;
    if (!audioCtx) audioCtx = new Ctor();
    if (audioCtx.state === 'suspended') audioCtx.resume().catch(() => {});
  } catch {
    // Ignore unsupported audio contexts.
  }
}

document.addEventListener('pointerdown', unlockAudio, { once: true });

function playOfferChime() {
  if (soundMuted) return;
  try {
    unlockAudio();
    if (!audioCtx || audioCtx.state !== 'running') return;
    const now = audioCtx.currentTime;
    [587.33, 880].forEach((freq, idx) => {
      const osc = audioCtx.createOscillator();
      const gain = audioCtx.createGain();
      osc.type = 'sine';
      osc.frequency.setValueAtTime(freq, now + idx * 0.13);
      gain.gain.setValueAtTime(0.0001, now + idx * 0.13);
      gain.gain.exponentialRampToValueAtTime(0.14, now + idx * 0.13 + 0.02);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + idx * 0.13 + 0.24);
      osc.connect(gain);
      gain.connect(audioCtx.destination);
      osc.start(now + idx * 0.13);
      osc.stop(now + idx * 0.13 + 0.26);
    });
  } catch {
    // Ignore audio errors.
  }
}

function showToast(text, tone = 'info', durationMs = 4500, options = {}) {
  const metaMap = {
    info: { icon: 'ℹ', title: 'Update' },
    ok: { icon: '✓', title: 'Success' },
    warn: { icon: '↓', title: 'Action needed' },
    err: { icon: '!', title: 'Error' },
  };
  const meta = metaMap[tone] || metaMap.info;

  const node = document.createElement('div');
  node.className = 'toast ' + tone;
  node.style.setProperty('--toast-duration', durationMs + 'ms');

  const iconEl = document.createElement('div');
  iconEl.className = 'toast-icon';
  iconEl.setAttribute('aria-hidden', 'true');
  iconEl.textContent = options.icon || meta.icon;

  const content = document.createElement('div');
  content.className = 'toast-content';

  const titleEl = document.createElement('div');
  titleEl.className = 'toast-title';
  titleEl.textContent = options.title || meta.title;

  const msgEl = document.createElement('div');
  msgEl.className = 'toast-msg';
  msgEl.textContent = text;

  content.append(titleEl, msgEl);

  let timerId = null;
  const dismiss = () => {
    clearTimeout(timerId);
    node.remove();
  };

  if (options.actionLabel && typeof options.onAction === 'function') {
    const actions = document.createElement('div');
    actions.className = 'toast-actions';
    const actionBtn = document.createElement('button');
    actionBtn.type = 'button';
    actionBtn.className = 'toast-action-btn';
    actionBtn.textContent = options.actionLabel;
    actionBtn.addEventListener('click', () => {
      options.onAction();
      dismiss();
    });
    actions.appendChild(actionBtn);
    content.appendChild(actions);
  }

  const closeBtn = document.createElement('button');
  closeBtn.type = 'button';
  closeBtn.className = 'toast-close';
  closeBtn.setAttribute('aria-label', 'Dismiss notification');
  closeBtn.textContent = '×';
  closeBtn.addEventListener('click', dismiss);

  const bar = document.createElement('div');
  bar.className = 'toast-bar';

  node.append(iconEl, content, closeBtn, bar);
  el.toastLayer.appendChild(node);

  timerId = setTimeout(dismiss, durationMs);
}

function updateNotifStatusUi() {
  if (!('Notification' in window)) {
    el.notifStatusText.textContent = 'Not supported in this browser.';
    el.enableNotifBtn.hidden = true;
    return;
  }
  const perm = Notification.permission;
  if (perm === 'granted') {
    el.notifStatusText.textContent = 'Background desktop alerts enabled.';
    el.enableNotifBtn.textContent = 'Enabled';
    el.enableNotifBtn.disabled = true;
  } else if (perm === 'denied') {
    el.notifStatusText.textContent = 'Blocked in browser site settings.';
    el.enableNotifBtn.textContent = 'Blocked';
    el.enableNotifBtn.disabled = true;
  } else {
    el.notifStatusText.textContent = 'Notify when this tab is in the background.';
    el.enableNotifBtn.textContent = 'Enable';
    el.enableNotifBtn.disabled = false;
  }
}

el.enableNotifBtn.addEventListener('click', async () => {
  if (!('Notification' in window)) return;
  try {
    await Notification.requestPermission();
  } catch {
    // Ignore permission errors.
  }
  updateNotifStatusUi();
});

function fireDesktopOfferNotification(fileName, fileSize) {
  if (!('Notification' in window) || Notification.permission !== 'granted') return;
  if (!document.hidden) return;
  try {
    const n = new Notification('Incoming file on CipherDrop', {
      body: fileName + ' (' + formatBytes(fileSize) + ') — tap to accept.',
      tag: 'cipherdrop-incoming',
    });
    n.onclick = () => {
      window.focus();
      n.close();
      scrollToPendingOffer();
    };
  } catch {
    // Mobile browsers may throw TypeError on non-persistent Notification().
  }
}

function updateSoundUi() {
  el.soundIcon.textContent = soundMuted ? '🔕' : '🔔';
  el.soundToggleBtn.classList.toggle('muted', soundMuted);
  el.soundToggleBtn.title = soundMuted ? 'Sound muted — click to unmute' : 'Incoming chime on — click to mute';
}

el.soundToggleBtn.addEventListener('click', () => {
  soundMuted = !soundMuted;
  writeStore(STORAGE.SOUND_MUTED, soundMuted ? '1' : '');
  updateSoundUi();
  if (!soundMuted) playOfferChime();
});

/* Incoming offer attention bar + title flash */
function getPendingOffers() {
  const list = [];
  transfers.forEach((tx) => {
    if (tx.status === 'offered') list.push(tx);
  });
  return list;
}

function syncPendingAlerts() {
  const pending = getPendingOffers();
  if (pending.length === 0) {
    el.incomingAlertBar.hidden = true;
    el.pendingBadge.hidden = true;
    if (titleFlashTimer) {
      clearInterval(titleFlashTimer);
      titleFlashTimer = null;
    }
    document.title = BASE_TITLE;
    return;
  }

  el.pendingBadge.hidden = false;
  el.pendingBadge.textContent = pending.length + ' awaiting';
  el.incomingAlertBar.hidden = false;
  el.incomingAlertText.textContent = pending.length === 1
    ? 'Incoming file waiting for your approval: "' + pending[0].name + '" (' + formatBytes(pending[0].size) + ')'
    : pending.length + ' incoming files are waiting for your approval to begin receiving.';

  if (!titleFlashTimer) {
    titleFlashToggle = true;
    document.title = '(' + pending.length + ') Incoming file! — CipherDrop';
    titleFlashTimer = setInterval(() => {
      const count = getPendingOffers().length;
      if (count === 0) {
        syncPendingAlerts();
        return;
      }
      titleFlashToggle = !titleFlashToggle;
      document.title = titleFlashToggle
        ? '(' + count + ') Incoming file! — CipherDrop'
        : BASE_TITLE;
    }, 1100);
  }
}

function scrollToPendingOffer() {
  const firstOffer = el.transferList.querySelector('.tx-card.offered');
  if (firstOffer) {
    firstOffer.scrollIntoView({ behavior: 'smooth', block: 'center' });
    firstOffer.classList.remove('offer-flash');
    void firstOffer.offsetWidth;
    firstOffer.classList.add('offer-flash');
  } else {
    el.transfersSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
}

el.reviewOfferBtn.addEventListener('click', scrollToPendingOffer);

/* Banners & status */
function showBanner(msg) {
  el.globalBannerText.textContent = msg;
  el.globalBanner.hidden = false;
}

function clearBanner() {
  el.globalBanner.hidden = true;
  el.globalBannerText.textContent = '';
}

el.globalBannerClose.addEventListener('click', clearBanner);

function setConnStatus(tone, label) {
  el.connBadge.className = 'status-pill ' + tone;
  el.connText.textContent = label;
}

function setDropReady(ready, subText) {
  el.browseBtn.disabled = !ready;
  el.dropZone.classList.toggle('ready', ready);
  el.dropZone.classList.toggle('disabled', !ready);
  el.dropTitle.textContent = ready
    ? 'Drop files to send encrypted'
    : 'Pair a peer to start dropping files';
  if (subText) el.dropSub.textContent = subText;
}

/* Connected peers counter & popover */
function renderPeersDirectory() {
  const count = Math.max(1, remotePeer ? 2 : signalingPeerCount);
  el.peersCountText.textContent = count + ' / 2';
  el.peersDot.classList.toggle('full', Boolean(remotePeer) || count >= 2);
  el.popoverRoomSub.textContent = 'room: ' + (activeRoomId || '—');

  el.peersList.textContent = '';

  const makePeerItem = (peer, isSelf) => {
    const li = document.createElement('li');
    li.className = 'peer-item';

    const av = document.createElement('div');
    av.className = isSelf ? 'peer-avatar' : 'peer-avatar remote';
    av.textContent = (peer.name || '?').charAt(0).toUpperCase();

    const info = document.createElement('div');
    info.className = 'peer-info';

    const topRow = document.createElement('div');
    topRow.className = 'peer-name-row';
    const nameEl = document.createElement('span');
    nameEl.className = 'peer-name';
    nameEl.textContent = isSelf ? peer.name + ' (You)' : peer.name;

    const idChip = document.createElement('span');
    idChip.className = 'chip mono';
    idChip.textContent = peer.peerId ? '#' + peer.peerId : (peer.role || '—');

    topRow.append(nameEl, idChip);

    const meta = document.createElement('div');
    meta.className = 'peer-meta';
    meta.textContent = (peer.browser || 'Browser') + ' · ' + (peer.os || 'Web') + ' · ' + (peer.role || 'pending');

    info.append(topRow, meta);
    li.append(av, info);
    return li;
  };

  el.peersList.appendChild(makePeerItem(localProfile, true));

  if (remotePeer) {
    el.peersList.appendChild(makePeerItem(remotePeer, false));
  } else if (signalingPeerCount >= 2) {
    const li = document.createElement('li');
    li.className = 'peer-item';
    li.textContent = 'Second device joined — verifying encryption keys…';
    li.style.fontSize = '12px';
    li.style.color = 'var(--text-2)';
    el.peersList.appendChild(li);
  }
}

function setPeersPopoverOpen(open) {
  el.peersPopover.hidden = !open;
  el.peersBtn.setAttribute('aria-expanded', String(open));
  if (open) renderPeersDirectory();
}

el.peersBtn.addEventListener('click', (e) => {
  e.stopPropagation();
  setPeersPopoverOpen(el.peersPopover.hidden);
});
el.peersPopoverClose.addEventListener('click', () => setPeersPopoverOpen(false));
el.peersPopover.addEventListener('click', (e) => e.stopPropagation());
document.addEventListener('click', () => {
  if (!el.peersPopover.hidden) setPeersPopoverOpen(false);
});

el.displayNameForm.addEventListener('submit', (e) => {
  e.preventDefault();
  const next = sanitizeDisplayName(el.displayNameInput.value, deviceInfo.fallbackName);
  localProfile.name = next;
  el.displayNameInput.value = next;
  writeStore(STORAGE.DISPLAY_NAME, next);
  if (activeEngine) activeEngine.updateLocalProfile(next);
  renderPeersDirectory();
  el.saveNameBtn.textContent = 'Saved';
  setTimeout(() => {
    el.saveNameBtn.textContent = 'Save';
  }, 1100);
});

/* Wake Lock while transfers run */
async function syncWakeLock() {
  const active = Boolean(activeEngine && activeEngine.hasActiveTransfers());
  if (active && !wakeLockSentinel && 'wakeLock' in navigator && !document.hidden) {
    try {
      wakeLockSentinel = await navigator.wakeLock.request('screen');
      wakeLockSentinel.addEventListener('release', () => {
        wakeLockSentinel = null;
      });
    } catch {
      wakeLockSentinel = null;
    }
  } else if (!active && wakeLockSentinel) {
    try {
      await wakeLockSentinel.release();
    } catch {
      // Ignore release errors.
    }
    wakeLockSentinel = null;
  }
}

document.addEventListener('visibilitychange', () => {
  if (!document.hidden) syncWakeLock();
});

/* QR & invite helpers */
function parseKeyFromHash(hashStr) {
  const cleaned = String(hashStr || '').replace(/^#/, '');
  return (new URLSearchParams(cleaned).get('k') || '').trim();
}

function isLocalhostHost(hostname) {
  return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]';
}

function getEffectiveOrigin() {
  const override = readStore(STORAGE.ORIGIN_OVERRIDE).trim();
  if (override) {
    try {
      const u = new URL(override);
      if (u.protocol === 'https:' || u.protocol === 'http:') return u.origin;
    } catch {
      // Fall back to window origin.
    }
  }
  return window.location.origin;
}

function buildInviteUrl() {
  return getEffectiveOrigin() + window.location.pathname + '?r=' + encodeURIComponent(activeRoomId) + '#k=' + activeKeyFragment;
}

function renderQrCode() {
  const url = buildInviteUrl();
  const svgStr = encodeQR(url, 'svg', { border: 2 });
  const parsed = new DOMParser().parseFromString(svgStr, 'image/svg+xml');
  const svgNode = parsed.documentElement;
  if (svgNode && svgNode.tagName.toLowerCase() === 'svg') {
    svgNode.setAttribute('role', 'img');
    svgNode.setAttribute('aria-label', 'CipherDrop pairing QR code for room ' + activeRoomId);
    el.qrBox.replaceChildren(document.importNode(svgNode, true));
  }

  let host = window.location.hostname;
  try {
    host = new URL(getEffectiveOrigin()).hostname;
  } catch {
    // Keep window hostname.
  }
  el.localhostWarn.hidden = !isLocalhostHost(host);
}

function updateSaveModeChip() {
  if (supportsSaveFilePicker()) {
    el.saveModeChip.textContent = 'Disk stream';
    el.saveModeChip.className = 'chip mono ok';
  } else {
    el.saveModeChip.textContent = 'Blob fallback';
    el.saveModeChip.className = 'chip mono warn';
  }
}

function updateMetricsHud(metrics) {
  const enc = metrics.framesEncrypted || 0;
  const dec = metrics.framesDecrypted || 0;
  const fail = metrics.gcmAuthFailures || 0;
  const buf = metrics.bufferedAmount || 0;

  el.hudFrames.textContent = enc + ' / ' + dec;
  el.hudAuthFail.textContent = String(fail);
  el.hudAuthFail.className = fail > 0 ? 'metric-value mono err' : 'metric-value mono ok';
  el.hudWireBytes.textContent = formatBytes(metrics.wireBytesSent || 0) + ' / ' + formatBytes(metrics.wireBytesReceived || 0);

  if (metrics.epochId) el.epochVal.textContent = '#' + metrics.epochId;

  const pct = Math.min(100, Math.round((buf / HIGH_WATER_MARK) * 100));
  el.hudBufferText.textContent = formatBytes(buf) + ' / ' + formatBytes(HIGH_WATER_MARK);
  el.hudBufferFill.style.width = pct + '%';

  const sctpText = maxMessageSize ? maxMessageSize.toLocaleString() + ' B' : '—';
  el.hudSctp.textContent = MAX_WIRE_FRAME.toLocaleString() + ' B / ' + sctpText;
}

async function pollTelemetry() {
  if (!activeSession || !activeEngine) return;
  const stats = await activeSession.getTelemetry();

  if (stats.localCandidateType && stats.remoteCandidateType) {
    const proto = stats.protocol ? ' ' + stats.protocol.toUpperCase() : '';
    el.hudIcePath.textContent = stats.localCandidateType + ' ↔ ' + stats.remoteCandidateType + proto;
  } else if (stats.connected) {
    el.hudIcePath.textContent = 'Direct P2P';
  } else {
    el.hudIcePath.textContent = 'Pending';
  }

  el.hudRtt.textContent = stats.rttMs !== null ? stats.rttMs + ' ms' : '—';
  if (stats.maxMessageSize) maxMessageSize = stats.maxMessageSize;

  updateMetricsHud({
    ...activeEngine.getMetrics(),
    bufferedAmount: stats.bufferedAmount,
  });
}

function startTelemetryLoop() {
  stopTelemetryLoop();
  pollTelemetry();
  telemetryTimer = setInterval(pollTelemetry, 1000);
}

function stopTelemetryLoop() {
  if (telemetryTimer) {
    clearInterval(telemetryTimer);
    telemetryTimer = null;
  }
}

/* Transfer cards */
function txKey(snapshot) {
  return snapshot.direction + ':' + snapshot.fileId;
}

function statusChipInfo(status) {
  if (status === 'offered') return { text: 'Action needed', cls: 'chip mono warn' };
  if (status === 'queued') return { text: 'Queued', cls: 'chip mono' };
  if (status === 'waiting-accept') return { text: 'Waiting accept', cls: 'chip mono warn' };
  if (status === 'sending') return { text: 'Sending', cls: 'chip mono' };
  if (status === 'receiving') return { text: 'Receiving', cls: 'chip mono' };
  if (status === 'verifying') return { text: 'Verifying', cls: 'chip mono warn' };
  if (status === 'verified') return { text: 'Verified', cls: 'chip mono ok' };
  if (status === 'declined') return { text: 'Declined', cls: 'chip mono warn' };
  if (status === 'cancelled') return { text: 'Cancelled', cls: 'chip mono warn' };
  if (status === 'error') return { text: 'Failed', cls: 'chip mono err' };
  return { text: status, cls: 'chip mono' };
}

function syncTransferHeader() {
  const count = transfers.size;
  el.transferCount.textContent = String(count);
  el.transfersEmpty.hidden = count > 0;
  let hasFinished = false;
  transfers.forEach((tx) => {
    if (FINISHED_STATUSES.has(tx.status)) hasFinished = true;
  });
  el.clearDoneBtn.hidden = !hasFinished;
  syncPendingAlerts();
  syncWakeLock();
}

async function openSavePickerSafely(filename, mime) {
  const opts = buildSavePickerOptions(filename, mime);
  try {
    return await window.showSaveFilePicker(opts);
  } catch (err) {
    if (err && err.name === 'AbortError') return null;
    if (err && err.name === 'TypeError') {
      try {
        return await window.showSaveFilePicker({ suggestedName: opts.suggestedName, startIn: 'downloads' });
      } catch (err2) {
        if (err2 && err2.name === 'AbortError') return null;
        return await window.showSaveFilePicker({ suggestedName: opts.suggestedName });
      }
    }
    throw err;
  }
}

function renderTransferCard(snapshot) {
  const key = txKey(snapshot);
  const existing = transfers.get(key);
  const merged = { ...(existing || {}), ...snapshot };
  if (snapshot.blob) merged.blob = snapshot.blob;
  transfers.set(key, merged);

  let card = cardElements.get(key);
  if (!card) {
    card = document.createElement('li');
    cardElements.set(key, card);
    el.transferList.prepend(card);
  }

  const pct = merged.size === 0
    ? (merged.status === 'verified' ? 100 : 0)
    : Math.min(100, Math.round((merged.bytesTransferred / merged.size) * 100));

  card.className = 'tx-card ' + merged.status;
  card.textContent = '';

  const top = document.createElement('div');
  top.className = 'tx-top';

  const titleWrap = document.createElement('div');
  titleWrap.className = 'tx-title-wrap';
  const nameEl = document.createElement('div');
  nameEl.className = 'tx-name';
  nameEl.textContent = (merged.direction === 'send' ? '↑ ' : '↓ ') + merged.name;
  nameEl.title = merged.name;

  const metaEl = document.createElement('div');
  metaEl.className = 'tx-meta mono';
  const modeTag = merged.saveMode ? ' · ' + (merged.saveMode === 'disk' ? 'Disk stream' : 'Blob RAM') : '';
  metaEl.textContent = formatBytes(merged.size) + ' · ' + merged.totalChunks + ' chunks' + modeTag;
  titleWrap.append(nameEl, metaEl);

  const chipInfo = statusChipInfo(merged.status);
  const chip = document.createElement('span');
  chip.className = chipInfo.cls;
  chip.textContent = chipInfo.text;

  top.append(titleWrap, chip);
  card.appendChild(top);

  if (merged.status === 'offered') {
    const hint = document.createElement('div');
    hint.className = 'tx-offer-hint';
    hint.textContent = 'Sender is waiting — accept below to begin encrypted transfer.';
    card.appendChild(hint);

    const canPickDisk = supportsSaveFilePicker();
    if (!canPickDisk && merged.size > BLOB_WARN_BYTES) {
      const warnBox = document.createElement('div');
      warnBox.className = 'callout warn';
      warnBox.textContent =
        'Large file (' + formatBytes(merged.size) + '). This browser buffers received bytes in tab RAM.';
      card.appendChild(warnBox);
    }

    const actions = document.createElement('div');
    actions.className = 'tx-actions';

    if (canPickDisk) {
      const diskBtn = document.createElement('button');
      diskBtn.type = 'button';
      diskBtn.className = 'btn btn-primary btn-sm';
      diskBtn.textContent = 'Save to Disk';
      diskBtn.addEventListener('click', async () => {
        try {
          const handle = await openSavePickerSafely(merged.name, merged.mime);
          if (!handle) return;
          await activeEngine.acceptIncoming(merged.fileId, handle);
        } catch (err) {
          if (err && err.name === 'AbortError') return;
          showBanner('Could not open save picker: ' + (err && err.message ? err.message : 'permission denied'));
        }
      });
      actions.appendChild(diskBtn);

      const blobBtn = document.createElement('button');
      blobBtn.type = 'button';
      blobBtn.className = 'btn btn-secondary btn-sm';
      blobBtn.textContent = 'Browser Download';
      blobBtn.addEventListener('click', () => {
        activeEngine.acceptIncoming(merged.fileId, null);
      });
      actions.appendChild(blobBtn);
    } else {
      const acceptBtn = document.createElement('button');
      acceptBtn.type = 'button';
      acceptBtn.className = 'btn btn-primary btn-sm';
      acceptBtn.textContent = 'Accept & Download';
      acceptBtn.addEventListener('click', () => {
        activeEngine.acceptIncoming(merged.fileId, null);
      });
      actions.appendChild(acceptBtn);
    }

    const declineBtn = document.createElement('button');
    declineBtn.type = 'button';
    declineBtn.className = 'btn btn-danger btn-sm';
    declineBtn.textContent = 'Decline';
    declineBtn.addEventListener('click', () => {
      activeEngine.declineIncoming(merged.fileId);
    });
    actions.appendChild(declineBtn);

    card.appendChild(actions);
    syncTransferHeader();
    return;
  }

  if (['sending', 'receiving', 'verifying', 'verified'].includes(merged.status)) {
    const track = document.createElement('div');
    track.className = 'progress-track';
    const fill = document.createElement('div');
    fill.className = merged.status === 'verified' ? 'progress-fill verified' : 'progress-fill';
    fill.style.width = pct + '%';
    track.appendChild(fill);
    card.appendChild(track);

    const statsRow = document.createElement('div');
    statsRow.className = 'tx-stats mono';
    const left = document.createElement('span');
    left.textContent = formatBytes(merged.bytesTransferred) + ' / ' + formatBytes(merged.size) + ' (' + pct + '%)';
    const right = document.createElement('span');
    if (merged.status === 'verified') {
      right.textContent = formatSpeed(merged.speedBps) + ' avg · ' + formatDuration(merged.elapsedMs);
    } else {
      const eta = formatEta(merged.size - merged.bytesTransferred, merged.speedBps);
      right.textContent = eta ? formatSpeed(merged.speedBps) + ' · ' + eta : formatSpeed(merged.speedBps);
    }
    statsRow.append(left, right);
    card.appendChild(statsRow);
  }

  if (merged.status === 'verified' && merged.direction === 'receive' && merged.savedAs) {
    const saved = document.createElement('div');
    saved.className = 'tx-saved';
    saved.textContent = 'Saved as: ' + merged.savedAs;
    card.appendChild(saved);
  }

  if (merged.sha256 && merged.status === 'verified') {
    const hashBox = document.createElement('div');
    hashBox.className = 'tx-hash mono';
    hashBox.title = 'SHA-256: ' + merged.sha256;
    hashBox.textContent = 'SHA-256 ✓ ' + merged.sha256;
    card.appendChild(hashBox);
  }

  if (merged.error && merged.status === 'error') {
    const errBox = document.createElement('div');
    errBox.className = 'tx-error';
    errBox.textContent = merged.error;
    card.appendChild(errBox);
  }

  const actions = document.createElement('div');
  actions.className = 'tx-actions';

  if (['queued', 'waiting-accept', 'sending', 'receiving'].includes(merged.status)) {
    const cancelBtn = document.createElement('button');
    cancelBtn.type = 'button';
    cancelBtn.className = 'btn btn-danger btn-xs';
    cancelBtn.textContent = 'Cancel';
    cancelBtn.addEventListener('click', () => {
      activeEngine.cancelTransfer(merged.fileId, merged.direction);
    });
    actions.appendChild(cancelBtn);
  }

  if (merged.status === 'verified' && merged.blob) {
    const saveAgainBtn = document.createElement('button');
    saveAgainBtn.type = 'button';
    saveAgainBtn.className = 'btn btn-secondary btn-xs';
    saveAgainBtn.textContent = 'Save Copy';
    saveAgainBtn.addEventListener('click', () => {
      triggerBlobDownload(merged.blob, merged.savedAs || merged.name);
    });
    actions.appendChild(saveAgainBtn);
  }

  if (actions.childNodes.length > 0) card.appendChild(actions);
  syncTransferHeader();
}

function handleIncomingOffer(snapshot) {
  renderTransferCard(snapshot);
  playOfferChime();
  if (navigator.vibrate) {
    try {
      navigator.vibrate([110, 60, 110]);
    } catch {
      // Ignore vibration errors.
    }
  }
showToast(
    snapshot.name + ' (' + formatBytes(snapshot.size) + ') — waiting for your approval to begin receiving.',
    'warn',
    8500,
    {
      title: 'Incoming file',
      actionLabel: 'Review & Accept',
      onAction: scrollToPendingOffer,
    }
  );
  fireDesktopOfferNotification(snapshot.name, snapshot.size);

  if (autoAccept && snapshot.size <= BLOB_WARN_BYTES && activeEngine) {
    activeEngine.acceptIncoming(snapshot.fileId, null);
    showToast('Auto-accepted "' + snapshot.name + '"', 'ok', 3500);
  }
}

function handleSelectedFiles(fileList) {
  if (!activeEngine || !activeEngine.isReady()) {
    showBanner('Wait until the peer connection shows "P2P Encrypted" before sending.');
    return;
  }
  const files = Array.from(fileList || []);
  if (files.length === 0) return;
  files.forEach((file) => activeEngine.enqueueFile(file));
}

function extractDroppedFiles(dataTransfer) {
  const files = [];
  let skippedFolder = false;
  if (dataTransfer.items && dataTransfer.items.length > 0) {
    for (const item of dataTransfer.items) {
      if (item.kind !== 'file') continue;
      if (typeof item.webkitGetAsEntry === 'function') {
        const entry = item.webkitGetAsEntry();
        if (entry && entry.isDirectory) {
          skippedFolder = true;
          continue;
        }
      }
      const f = item.getAsFile();
      if (f) files.push(f);
    }
  } else if (dataTransfer.files) {
    for (const f of dataTransfer.files) files.push(f);
  }
  if (skippedFolder) {
    showToast('Folders cannot be sent directly — zip the folder first.', 'warn', 4500);
  }
  return files;
}

/* Dropzone, full-window drag & Ctrl+V paste */
el.browseBtn.addEventListener('click', (e) => {
  e.stopPropagation();
  if (activeEngine && activeEngine.isReady()) el.fileInput.click();
});

el.dropZone.addEventListener('click', () => {
  if (activeEngine && activeEngine.isReady()) el.fileInput.click();
});

el.dropZone.addEventListener('keydown', (e) => {
  if ((e.key === 'Enter' || e.key === ' ') && activeEngine && activeEngine.isReady()) {
    e.preventDefault();
    el.fileInput.click();
  }
});

el.fileInput.addEventListener('change', () => {
  handleSelectedFiles(el.fileInput.files);
  el.fileInput.value = '';
});

let dragDepth = 0;
window.addEventListener('dragenter', (e) => {
  if (!e.dataTransfer || !Array.from(e.dataTransfer.types || []).includes('Files')) return;
  e.preventDefault();
  dragDepth += 1;
  if (activeEngine && activeEngine.isReady()) el.dropZone.classList.add('drag-over');
});

window.addEventListener('dragover', (e) => {
  if (!e.dataTransfer || !Array.from(e.dataTransfer.types || []).includes('Files')) return;
  e.preventDefault();
});

window.addEventListener('dragleave', () => {
  dragDepth = Math.max(0, dragDepth - 1);
  if (dragDepth === 0) el.dropZone.classList.remove('drag-over');
});

window.addEventListener('drop', (e) => {
  if (!e.dataTransfer || !Array.from(e.dataTransfer.types || []).includes('Files')) return;
  e.preventDefault();
  dragDepth = 0;
  el.dropZone.classList.remove('drag-over');
  handleSelectedFiles(extractDroppedFiles(e.dataTransfer));
});

window.addEventListener('paste', (e) => {
  const tag = document.activeElement?.tagName;
  if (tag === 'INPUT' || tag === 'TEXTAREA') return;
  const files = e.clipboardData?.files;
  if (!files || files.length === 0) return;
  if (!activeEngine || !activeEngine.isReady()) return;
  e.preventDefault();
  handleSelectedFiles(files);
  showToast('Queued ' + files.length + ' pasted item(s) for transfer.', 'info', 2500);
});

/* Preferences & controls */
el.autoAcceptToggle.addEventListener('change', () => {
  autoAccept = el.autoAcceptToggle.checked;
  writeStore(STORAGE.AUTO_ACCEPT, autoAccept ? '1' : '');
});

el.turnForm.addEventListener('submit', (e) => {
  e.preventDefault();
  const url = el.turnUrlInput.value.trim();
  if (url && !/^(turns?|stuns?):/i.test(url)) {
    showBanner('TURN/STUN URL must start with turn:, turns:, stun:, or stuns:');
    return;
  }
  const cfg = url ? {
    url,
    username: el.turnUserInput.value.trim(),
    credential: el.turnCredInput.value,
  } : null;
  writeStore(STORAGE.TURN_CONFIG, cfg ? JSON.stringify(cfg) : '');
  showToast(cfg ? 'Saved TURN relay — reconnecting…' : 'Cleared TURN relay — reconnecting…', 'ok', 2800);
  startPeerSession();
});

el.clearTurnBtn.addEventListener('click', () => {
  el.turnUrlInput.value = '';
  el.turnUserInput.value = '';
  el.turnCredInput.value = '';
  writeStore(STORAGE.TURN_CONFIG, '');
  showToast('TURN relay cleared.', 'info', 2500);
  startPeerSession();
});

el.copyLinkBtn.addEventListener('click', async () => {
  const url = buildInviteUrl();
  try {
    await navigator.clipboard.writeText(url);
    el.copyLinkBtn.textContent = 'Copied URL ✓';
    showToast('Invite link copied (includes #k= key).', 'ok', 2600);
    setTimeout(() => {
      el.copyLinkBtn.textContent = 'Copy Invite Link';
    }, 1400);
  } catch {
    showBanner('Clipboard blocked — copy manually: ' + url);
  }
});

el.toggleJoinBtn.addEventListener('click', () => {
  el.pasteJoinForm.hidden = !el.pasteJoinForm.hidden;
  if (!el.pasteJoinForm.hidden) el.pasteJoinInput.focus();
});

el.pasteJoinForm.addEventListener('submit', (e) => {
  e.preventDefault();
  const raw = el.pasteJoinInput.value.trim();
  try {
    const parsed = new URL(raw, window.location.origin);
    const r = parsed.searchParams.get('r');
    const k = parseKeyFromHash(parsed.hash);
    if (!r || !k) {
      showBanner('Link must include both ?r=<roomId> and #k=<key>.');
      return;
    }
    window.location.href = window.location.pathname + '?r=' + encodeURIComponent(r) + '#k=' + k;
  } catch {
    showBanner('That does not look like a valid CipherDrop invite URL.');
  }
});

el.originOverrideForm.addEventListener('submit', (e) => {
  e.preventDefault();
  const raw = el.originOverrideInput.value.trim();
  if (!raw) {
    writeStore(STORAGE.ORIGIN_OVERRIDE, '');
    renderQrCode();
    return;
  }
  try {
    const u = new URL(raw);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new Error('Invalid protocol');
    writeStore(STORAGE.ORIGIN_OVERRIDE, u.origin);
    el.originOverrideInput.value = u.origin;
    renderQrCode();
    showToast('QR code updated for ' + u.origin, 'ok', 2500);
  } catch {
    showBanner('Enter a valid origin like https://192.168.1.42:5173');
  }
});

el.clearDoneBtn.addEventListener('click', () => {
  Array.from(transfers.entries()).forEach(([key, tx]) => {
    if (FINISHED_STATUSES.has(tx.status)) {
      tx.blob = null;
      transfers.delete(key);
      const node = cardElements.get(key);
      if (node) {
        node.remove();
        cardElements.delete(key);
      }
    }
  });
  syncTransferHeader();
});

el.reconnectBtn.addEventListener('click', () => {
  clearBanner();
  startPeerSession();
});

el.newSessionBtn.addEventListener('click', () => {
  if (activeEngine && activeEngine.hasActiveTransfers()) {
    if (!window.confirm('A transfer is still running. Leave and create a new room?')) return;
  }
  if (activeSession) activeSession.close();
  window.location.href = window.location.pathname;
});

window.addEventListener('beforeunload', (e) => {
  if (activeEngine && activeEngine.hasActiveTransfers()) {
    e.preventDefault();
    e.returnValue = '';
  }
});

window.addEventListener('pagehide', () => {
  stopTelemetryLoop();
  if (activeSession) activeSession.close();
});

/* Session lifecycle */
function startPeerSession() {
  stopTelemetryLoop();
  if (activeSession) {
    activeSession.close();
    activeSession = null;
  }

  remotePeer = null;
  signalingPeerCount = 1;
  maxMessageSize = null;
  el.epochVal.textContent = 'Awaiting peer';
  el.reconnectBtn.hidden = true;
  setDropReady(false, 'Connecting to signaling relay…');
  setConnStatus('waiting', 'Connecting…');
  renderPeersDirectory();

  const iceServers = buildIceServers(readTurnConfig());

  const engine = new TransferEngine({
    session: null,
    rootKeyMaterial: activeRootKeyMaterial,
    localProfile,
    role: null,
    callbacks: {
      onOutgoingUpdate: (snap) => {
        renderTransferCard(snap);
        if (snap.status === 'verified') showToast('Sent & verified: ' + snap.name, 'ok', 3500);
      },
      onIncomingOffer: handleIncomingOffer,
      onIncomingUpdate: (snap) => {
        renderTransferCard(snap);
        if (snap.status === 'verified') {
          showToast('Received & verified: ' + (snap.savedAs || snap.name), 'ok', 4000);
        }
      },
      onPeerVerified: ({ peer, epochId }) => {
        remotePeer = peer;
        signalingPeerCount = 2;
        el.epochVal.textContent = '#' + epochId;
        clearBanner();
        setConnStatus('connected', 'P2P Encrypted');
        setDropReady(true, 'Connected to ' + peer.name + ' — drop files anywhere or press Ctrl+V.');
        renderPeersDirectory();
        showToast(peer.name + ' paired with verified AES-GCM keys.', 'ok', 3600);
        startTelemetryLoop();
      },
      onPeerUpdated: ({ peer }) => {
        remotePeer = peer;
        renderPeersDirectory();
        if (activeEngine && activeEngine.isReady()) {
          setDropReady(true, 'Connected to ' + peer.name + ' — drop files anywhere or press Ctrl+V.');
        }
      },
      onMetrics: updateMetricsHud,
      onSecurityFailure: (err) => {
        showBanner(err.message);
        setConnStatus('error', 'Key mismatch');
        setDropReady(false, 'Key verification failed. Make sure both devices use the exact same invite link.');
        if (activeSession) activeSession.destroyPeer('Key verification failed');
      },
      onError: (err) => showBanner(err && err.message ? err.message : 'Transfer error'),
    },
  });

  const session = new WebRTCSession({
    roomId: activeRoomId,
    iceServers,
    callbacks: {
      onJoined: ({ role, peerId, peerCount }) => {
        localProfile.role = role;
        localProfile.peerId = peerId || '';
        signalingPeerCount = peerCount;
        el.roleChip.textContent = role;
        engine.setContext(activeRootKeyMaterial, role, peerId);
        renderPeersDirectory();
      },
      onState: ({ stage, peerCount }) => {
        if (typeof peerCount === 'number') {
          signalingPeerCount = peerCount;
          renderPeersDirectory();
        }
        if (stage === 'signaling-connecting' && !engine.isReady()) {
          setConnStatus('waiting', 'Signaling…');
        } else if (stage === 'waiting-for-peer') {
          setConnStatus('waiting', 'Waiting for peer');
          setDropReady(false, 'Scan the QR code from a second device or open the invite link in another tab.');
        } else if (stage === 'connecting-p2p' || stage === 'p2p-connecting') {
          setConnStatus('waiting', 'Negotiating P2P…');
        } else if (stage === 'handshaking') {
          setConnStatus('waiting', 'Verifying keys…');
        } else if (stage === 'signaling-closed' && !session.isOpen()) {
          setConnStatus('error', 'Signaling offline');
          el.reconnectBtn.hidden = false;
          setDropReady(false, 'Signaling unreachable — retrying automatically. Verify `npm run signal` is running.');
        } else if (stage === 'p2p-disconnected' || stage === 'p2p-failed') {
          setConnStatus('error', 'P2P disconnected');
          el.reconnectBtn.hidden = false;
          setDropReady(false, 'Direct peer connection dropped. Reconnect or scan the QR code again.');
        } else if (stage === 'room-full') {
          setConnStatus('error', 'Room full (2/2)');
          showBanner('This room already has two paired devices. Click "New Room" for a fresh drop.');
        }
      },
      onChannelOpen: ({ role, maxMessageSize: sctpMax }) => {
        maxMessageSize = sctpMax;
        engine.setContext(activeRootKeyMaterial, role, session.peerId);
        engine.beginHandshake();
        updateMetricsHud(engine.getMetrics());
      },
      onChannelMessage: (raw) => {
        engine.handleWireMessage(raw);
      },
      onBufferedAmountLow: ({ bufferedAmount }) => {
        updateMetricsHud({ ...engine.getMetrics(), bufferedAmount });
      },
      onChannelClose: () => {
        stopTelemetryLoop();
        remotePeer = null;
        el.epochVal.textContent = 'Awaiting peer';
        engine.resetAll('Peer disconnected');
        renderPeersDirectory();
        setDropReady(false, 'Peer left the room. Waiting for them (or a new device) to rejoin…');
        setConnStatus('waiting', 'Waiting for peer');
      },
      onPeerLeft: ({ peerCount }) => {
        stopTelemetryLoop();
        remotePeer = null;
        signalingPeerCount = typeof peerCount === 'number' ? peerCount : 1;
        el.epochVal.textContent = 'Awaiting peer';
        engine.resetAll('Peer disconnected');
        renderPeersDirectory();
        showToast('Peer disconnected.', 'warn', 3000);
        setDropReady(false, 'Peer disconnected. Waiting for a device to scan the QR code…');
        setConnStatus('waiting', 'Waiting for peer');
      },
      onRoomFull: () => {
        setConnStatus('error', 'Room full');
      },
      onError: (err) => {
        if (!session.isOpen()) el.reconnectBtn.hidden = false;
        showBanner(err && err.message ? err.message : 'Connection error');
      },
    },
  });

  engine.session = session;
  activeSession = session;
  activeEngine = engine;
  session.connect();
}

async function bootstrap() {
  updateSaveModeChip();
  updateNotifStatusUi();

  soundMuted = readStore(STORAGE.SOUND_MUTED) === '1';
  updateSoundUi();

  autoAccept = readStore(STORAGE.AUTO_ACCEPT) === '1';
  el.autoAcceptToggle.checked = autoAccept;

  const savedName = readStore(STORAGE.DISPLAY_NAME);
  localProfile.name = sanitizeDisplayName(savedName, deviceInfo.fallbackName);
  el.displayNameInput.value = localProfile.name;

  el.originOverrideInput.value = readStore(STORAGE.ORIGIN_OVERRIDE);

  const savedTurn = readTurnConfig();
  if (savedTurn) {
    el.turnUrlInput.value = savedTurn.url || '';
    el.turnUserInput.value = savedTurn.username || '';
    el.turnCredInput.value = savedTurn.credential || '';
  }

  const urlParams = new URLSearchParams(window.location.search);
  const existingRoom = (urlParams.get('r') || '').trim();
  const existingKeyFrag = parseKeyFromHash(window.location.hash);

  try {
    if (existingRoom && !existingKeyFrag) {
      activeRoomId = existingRoom;
      el.roomIdVal.textContent = existingRoom;
      setConnStatus('error', 'Missing #k= key');
      setDropReady(false, 'The encryption key fragment was stripped from this link.');
      showBanner('Missing #k= encryption key in URL fragment. Click "New Room" or paste the complete invite link.');
      renderPeersDirectory();
      return;
    }

    let rawKeyBytes;
    if (existingRoom && existingKeyFrag) {
      activeRoomId = existingRoom;
      activeKeyFragment = existingKeyFrag;
      rawKeyBytes = base64UrlToBytes(existingKeyFrag);
    } else {
      activeRoomId = generateRoomId(9);
      rawKeyBytes = generateSessionKeyBytes();
      activeKeyFragment = bytesToBase64Url(rawKeyBytes);
      window.history.replaceState(
        {},
        '',
        window.location.pathname + '?r=' + encodeURIComponent(activeRoomId) + '#k=' + activeKeyFragment
      );
    }

    el.roomIdVal.textContent = activeRoomId;
    el.keyPrintVal.textContent = await computeKeyFingerprint(rawKeyBytes);
    activeRootKeyMaterial = await importRootKeyMaterial(rawKeyBytes);
    rawKeyBytes.fill(0);

    renderQrCode();
    renderPeersDirectory();
    startPeerSession();
  } catch (err) {
    setConnStatus('error', 'Crypto unavailable');
    setDropReady(false, 'Web Crypto requires HTTPS or localhost.');
    showBanner(err && err.message ? err.message : 'Failed to initialize session encryption.');
  }
}

bootstrap();