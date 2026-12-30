export const DATA_CHANNEL_LABEL = 'cipherdrop';

// Pause at 512 KiB and resume at <= 128 KiB for stronger LAN throughput with tiny RAM usage.
export const HIGH_WATER_MARK = 512 * 1024;
export const LOW_WATER_MARK = 128 * 1024;

// Warn browsers without disk streaming before buffering > 250 MB in RAM.
export const BLOB_WARN_BYTES = 250 * 1024 * 1024;
// Only hold completed Blob copies in memory for "Save Copy" up to 64 MB.
export const BLOB_RETAIN_COPY_MAX = 64 * 1024 * 1024;

export const MAX_FILENAME_LEN = 180;

export const MSG = Object.freeze({
  HELLO: 'peer-hello',
  PROFILE: 'peer-profile',
  OFFER: 'file-offer',
  ACCEPT: 'file-accept',
  DECLINE: 'file-decline',
  COMPLETE: 'file-complete',
  ACK: 'file-ack',
  CANCEL: 'file-cancel',
});

const CONTROL_AND_UNSAFE_RE = /[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069<>:"/\\|?*]+/g;
const WINDOWS_RESERVED_RE = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)/i;
const EXT_SAFE_RE = /^\.[A-Za-z0-9+.]{1,15}$/;
const BLOCKED_EXT_RE = /\.(lnk|local)$/i;
const MIME_SAFE_RE = /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/i;

const EXT_MIME_MAP = Object.freeze({
  '.pdf': 'application/pdf',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.avif': 'image/avif',
  '.heic': 'image/heic',
  '.mp4': 'video/mp4',
  '.mov': 'video/quicktime',
  '.mkv': 'video/x-matroska',
  '.webm': 'video/webm',
  '.mp3': 'audio/mpeg',
  '.wav': 'audio/wav',
  '.m4a': 'audio/mp4',
  '.ogg': 'audio/ogg',
  '.flac': 'audio/flac',
  '.txt': 'text/plain',
  '.md': 'text/markdown',
  '.csv': 'text/csv',
  '.json': 'application/json',
  '.xml': 'application/xml',
  '.yaml': 'application/x-yaml',
  '.yml': 'application/x-yaml',
  '.html': 'text/html',
  '.css': 'text/css',
  '.js': 'text/javascript',
  '.ts': 'text/plain',
  '.py': 'text/x-python',
  '.zip': 'application/zip',
  '.gz': 'application/gzip',
  '.tar': 'application/x-tar',
  '.rar': 'application/vnd.rar',
  '.7z': 'application/x-7z-compressed',
  '.doc': 'application/msword',
  '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  '.xls': 'application/vnd.ms-excel',
  '.xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  '.ppt': 'application/vnd.ms-powerpoint',
  '.pptx': 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  '.rtf': 'application/rtf',
  '.apk': 'application/vnd.android.package-archive',
});

export function sanitizeFilename(rawName) {
  let base = String(rawName || 'download')
    .replace(CONTROL_AND_UNSAFE_RE, '_')
    .replace(/^\.+/, '')
    .replace(/[.\s]+$/g, '')
    .trim();

  if (!base) base = 'download';
  if (WINDOWS_RESERVED_RE.test(base)) base = '_' + base;

  if (base.length <= MAX_FILENAME_LEN) return base;

  const dotIdx = base.lastIndexOf('.');
  if (dotIdx > 0 && base.length - dotIdx <= 16) {
    const ext = base.slice(dotIdx);
    return base.slice(0, MAX_FILENAME_LEN - ext.length).replace(/[.\s]+$/g, '') + ext;
  }
  return base.slice(0, MAX_FILENAME_LEN).replace(/[.\s]+$/g, '') || 'download';
}

export function sanitizeDisplayName(rawName, fallback) {
  const cleaned = String(rawName || '')
    .replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]+/g, '')
    .trim()
    .slice(0, 28);
  return cleaned || String(fallback || 'Device');
}

export function getFileExtension(filename) {
  const name = String(filename || '');
  const dotIdx = name.lastIndexOf('.');
  if (dotIdx <= 0 || dotIdx === name.length - 1) return '';
  const ext = name.slice(dotIdx).toLowerCase();
  if (!EXT_SAFE_RE.test(ext) || ext.endsWith('.') || BLOCKED_EXT_RE.test(ext)) return '';
  return ext;
}

/**
 * Builds Chromium showSaveFilePicker() options with explicit `types` so Windows/macOS
 * Save dialogs preserve the original file extension instead of stripping it.
 */
export function buildSavePickerOptions(filename, mime) {
  const safeName = sanitizeFilename(filename);
  const base = {
    id: 'cipherdrop-save',
    startIn: 'downloads',
    suggestedName: safeName,
  };

  const ext = getFileExtension(safeName);
  if (!ext) return base;

  const cleanMime = typeof mime === 'string' && MIME_SAFE_RE.test(mime.trim())
    ? mime.trim().toLowerCase()
    : '';
  const resolvedMime = (cleanMime && cleanMime !== 'application/octet-stream')
    ? cleanMime
    : (EXT_MIME_MAP[ext] || 'application/octet-stream');

  return {
    ...base,
    excludeAcceptAllOption: false,
    types: [
      {
        description: ext.slice(1).toUpperCase() + ' File',
        accept: { [resolvedMime]: [ext] },
      },
    ],
  };
}

export function formatBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return n + ' B';
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
  if (n < 1024 * 1024 * 1024) return (n / (1024 * 1024)).toFixed(2) + ' MB';
  return (n / (1024 * 1024 * 1024)).toFixed(2) + ' GB';
}

export function formatSpeed(bytesPerSec) {
  const n = Number(bytesPerSec) || 0;
  if (n <= 0) return '0 B/s';
  return formatBytes(n) + '/s';
}

export function formatDuration(ms) {
  const totalSec = Math.max(0, ms / 1000);
  if (totalSec < 60) return totalSec.toFixed(1) + 's';
  const mins = Math.floor(totalSec / 60);
  const secs = Math.round(totalSec % 60);
  return mins + 'm ' + secs + 's';
}

export function formatEta(remainingBytes, speedBps) {
  if (!speedBps || speedBps <= 0 || remainingBytes <= 0) return '';
  const secs = remainingBytes / speedBps;
  if (secs < 1) return '< 1s left';
  if (secs < 60) return Math.ceil(secs) + 's left';
  const mins = Math.floor(secs / 60);
  const rem = Math.round(secs % 60);
  return mins + 'm ' + rem + 's left';
}

export function supportsSaveFilePicker() {
  if (typeof window === 'undefined' || typeof window.showSaveFilePicker !== 'function') {
    return false;
  }
  try {
    return window.self === window.top;
  } catch {
    return false;
  }
}

export function detectLocalProfile() {
  const u = (navigator.userAgent || '').toLowerCase();
  let deviceKind = 'desktop';
  if (u.includes('ipad') || u.includes('tablet') || (u.includes('android') && !u.includes('mobile'))) {
    deviceKind = 'tablet';
  } else if (u.includes('iphone') || u.includes('ipod') || u.includes('android') || u.includes('mobile')) {
    deviceKind = 'mobile';
  }

  let os = 'Web';
  if (u.includes('iphone') || u.includes('ipad') || u.includes('ipod')) os = 'iOS';
  else if (u.includes('android')) os = 'Android';
  else if (u.includes('windows')) os = 'Windows';
  else if (u.includes('mac os x') || u.includes('macintosh')) os = 'macOS';
  else if (u.includes('cros')) os = 'ChromeOS';
  else if (u.includes('linux')) os = 'Linux';

  let browser = 'Browser';
  if (u.includes('edg/') || u.includes('edge/')) browser = 'Edge';
  else if (u.includes('opr/') || u.includes('opera')) browser = 'Opera';
  else if (u.includes('firefox/') || u.includes('fxios/')) browser = 'Firefox';
  else if (u.includes('chrome/') || u.includes('crios/')) browser = 'Chrome';
  else if (u.includes('safari/')) browser = 'Safari';

  return {
    os,
    browser,
    deviceKind,
    fallbackName: browser + ' · ' + os,
  };
}