export const PLAINTEXT_CHUNK_SIZE = 16000;
export const HEADER_SIZE = 16;
export const GCM_TAG_BYTES = 16;
export const MAX_WIRE_FRAME_SIZE = HEADER_SIZE + PLAINTEXT_CHUNK_SIZE + GCM_TAG_BYTES;

export const FRAME_CONTROL = 0x00;
export const FRAME_DATA = 0x01;
export const FRAME_HANDSHAKE = 0x02;
export const HANDSHAKE_VERSION = 0x01;
export const HANDSHAKE_SALT_BYTES = 32;
export const HANDSHAKE_SIZE = 3 + HANDSHAKE_SALT_BYTES;
export const FLAG_FINAL = 0x01;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function assertCryptoReady() {
  if (!globalThis.isSecureContext || !globalThis.crypto?.subtle) {
    throw new Error('Web Crypto requires HTTPS (or localhost). Open the https:// URL printed by Vite.');
  }
}

export function bytesToBase64Url(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlToBytes(b64u) {
  if (!/^[A-Za-z0-9_-]+$/.test(b64u)) {
    throw new Error('Invalid base64url key format.');
  }
  const normalized = b64u.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function generateSessionKeyBytes() {
  assertCryptoReady();
  const raw = new Uint8Array(32);
  crypto.getRandomValues(raw);
  return raw;
}

export function generateRoomId(byteLen = 9) {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  return bytesToBase64Url(bytes);
}

export function generateSalt(byteLen = HANDSHAKE_SALT_BYTES) {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  return bytes;
}

export async function importRootKeyMaterial(rawBytes) {
  assertCryptoReady();
  if (!(rawBytes instanceof Uint8Array) || rawBytes.byteLength !== 32) {
    throw new Error('Invalid session key length (expected 256-bit key).');
  }
  return crypto.subtle.importKey('raw', rawBytes, 'HKDF', false, ['deriveKey']);
}

export async function computeKeyFingerprint(rawBytes) {
  assertCryptoReady();
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', rawBytes));
  const hex = bytesToHex(digest.slice(0, 8)).toUpperCase();
  return hex.slice(0, 4) + ' · ' + hex.slice(4, 8) + ' · ' + hex.slice(8, 12) + ' · ' + hex.slice(12, 16);
}

/**
 * Derives independent per-connection directional AES-GCM-256 keys from the
 * URL-fragment root key + fresh CSPRNG salts from both peers (creator || joiner).
 */
export async function deriveEpochKeys(hkdfBaseKey, creatorSalt, joinerSalt, localRole) {
  const combinedSalt = new Uint8Array(creatorSalt.byteLength + joinerSalt.byteLength);
  combinedSalt.set(creatorSalt, 0);
  combinedSalt.set(joinerSalt, creatorSalt.byteLength);

  const c2jKey = await crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      salt: combinedSalt,
      info: textEncoder.encode('cipherdrop-v2-c2j'),
      hash: 'SHA-256',
    },
    hkdfBaseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );

  const j2cKey = await crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      salt: combinedSalt,
      info: textEncoder.encode('cipherdrop-v2-j2c'),
      hash: 'SHA-256',
    },
    hkdfBaseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );

  const epochDigest = new Uint8Array(await crypto.subtle.digest('SHA-256', combinedSalt));
  const epochId = bytesToHex(epochDigest.slice(0, 3)).toUpperCase();

  return localRole === 'creator'
    ? { txKey: c2jKey, rxKey: j2cKey, epochId }
    : { txKey: j2cKey, rxKey: c2jKey, epochId };
}

export function peekFrameType(buffer) {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  if (bytes.byteLength < 1) return -1;
  return bytes[0];
}

export function buildHandshakeFrame(directionByte, saltBytes) {
  const frame = new Uint8Array(HANDSHAKE_SIZE);
  frame[0] = FRAME_HANDSHAKE;
  frame[1] = HANDSHAKE_VERSION;
  frame[2] = directionByte & 0xff;
  frame.set(saltBytes, 3);
  return frame.buffer;
}

export function parseHandshakeFrame(buffer) {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  if (bytes.byteLength !== HANDSHAKE_SIZE) {
    throw new Error('Malformed handshake frame length.');
  }
  if (bytes[0] !== FRAME_HANDSHAKE || bytes[1] !== HANDSHAKE_VERSION) {
    throw new Error('Unsupported CipherDrop handshake version.');
  }
  const directionByte = bytes[2];
  if (directionByte !== 0 && directionByte !== 1) {
    throw new Error('Invalid handshake direction byte.');
  }
  return {
    directionByte,
    salt: new Uint8Array(bytes.subarray(3, HANDSHAKE_SIZE)),
  };
}

/**
 * 12-byte (96-bit) AES-GCM nonce layout:
 * [0]     direction   (0 = creator, 1 = joiner)
 * [1]     frameKind   (0 = control, 1 = data chunk)
 * [2..3]  reserved    (0)
 * [4..7]  seqOrFileId (uint32 BE)
 * [8..11] chunkIndex  (uint32 BE; 0 for control frames)
 */
export function buildIv(directionByte, frameKind, seqOrFileId, chunkIndex = 0) {
  const iv = new Uint8Array(12);
  const view = new DataView(iv.buffer);
  view.setUint8(0, directionByte & 0xff);
  view.setUint8(1, frameKind & 0xff);
  view.setUint16(2, 0, false);
  view.setUint32(4, seqOrFileId >>> 0, false);
  view.setUint32(8, chunkIndex >>> 0, false);
  return iv;
}

export function buildHeader(msgType, flags, directionByte, seqOrFileId, chunkIndex, totalChunks) {
  const header = new Uint8Array(HEADER_SIZE);
  const view = new DataView(header.buffer);
  view.setUint8(0, msgType & 0xff);
  view.setUint8(1, flags & 0xff);
  view.setUint8(2, directionByte & 0xff);
  view.setUint8(3, 0);
  view.setUint32(4, seqOrFileId >>> 0, false);
  view.setUint32(8, chunkIndex >>> 0, false);
  view.setUint32(12, totalChunks >>> 0, false);
  return header;
}

export function parseHeader(buffer) {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  if (bytes.byteLength < HEADER_SIZE + GCM_TAG_BYTES) {
    throw new Error('Malformed frame: shorter than header + GCM tag.');
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, HEADER_SIZE);
  return {
    msgType: view.getUint8(0),
    flags: view.getUint8(1),
    directionByte: view.getUint8(2),
    seqOrFileId: view.getUint32(4, false),
    chunkIndex: view.getUint32(8, false),
    totalChunks: view.getUint32(12, false),
    headerBytes: bytes.subarray(0, HEADER_SIZE),
    ciphertext: bytes.subarray(HEADER_SIZE),
  };
}

export async function encryptChunkFrame(txKey, directionByte, fileId, chunkIndex, totalChunks, plaintextBytes, isFinal) {
  const flags = isFinal ? FLAG_FINAL : 0;
  const header = buildHeader(FRAME_DATA, flags, directionByte, fileId, chunkIndex, totalChunks);
  const iv = buildIv(directionByte, FRAME_DATA, fileId, chunkIndex);
  const encrypted = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: header }, txKey, plaintextBytes)
  );
  const frame = new Uint8Array(HEADER_SIZE + encrypted.byteLength);
  frame.set(header, 0);
  frame.set(encrypted, HEADER_SIZE);
  return frame.buffer;
}

export async function encryptControlFrame(txKey, directionByte, controlSeq, obj) {
  const header = buildHeader(FRAME_CONTROL, 0, directionByte, controlSeq, 0, 0);
  const iv = buildIv(directionByte, FRAME_CONTROL, controlSeq, 0);
  const plaintext = textEncoder.encode(JSON.stringify(obj));
  const encrypted = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: header }, txKey, plaintext)
  );
  const frame = new Uint8Array(HEADER_SIZE + encrypted.byteLength);
  frame.set(header, 0);
  frame.set(encrypted, HEADER_SIZE);
  return frame.buffer;
}

export async function decryptFrame(rxKey, expectedRemoteDirection, buffer) {
  const parsed = parseHeader(buffer);
  if (parsed.directionByte !== expectedRemoteDirection) {
    throw new Error('Rejected frame with unexpected direction byte.');
  }
  if (parsed.msgType !== FRAME_CONTROL && parsed.msgType !== FRAME_DATA) {
    throw new Error('Rejected frame with unknown message type.');
  }
  const iv = buildIv(parsed.directionByte, parsed.msgType, parsed.seqOrFileId, parsed.chunkIndex);
  const plaintext = new Uint8Array(
    await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: parsed.headerBytes },
      rxKey,
      parsed.ciphertext
    )
  );
  if (parsed.msgType === FRAME_CONTROL) {
    return {
      kind: 'control',
      seq: parsed.seqOrFileId,
      message: JSON.parse(textDecoder.decode(plaintext)),
    };
  }
  return {
    kind: 'data',
    fileId: parsed.seqOrFileId,
    chunkIndex: parsed.chunkIndex,
    totalChunks: parsed.totalChunks,
    isFinal: (parsed.flags & FLAG_FINAL) !== 0,
    plaintext,
  };
}