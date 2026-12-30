import { createSHA256 } from 'hash-wasm';
import {
  PLAINTEXT_CHUNK_SIZE,
  FRAME_HANDSHAKE,
  generateSalt,
  bytesToHex,
  buildHandshakeFrame,
  parseHandshakeFrame,
  deriveEpochKeys,
  peekFrameType,
  encryptChunkFrame,
  encryptControlFrame,
  decryptFrame,
} from './crypto.js';
import {
  HIGH_WATER_MARK,
  BLOB_RETAIN_COPY_MAX,
  MSG,
  sanitizeFilename,
  sanitizeDisplayName,
} from './protocol.js';

const PROGRESS_THROTTLE_MS = 80;

export class TransferEngine {
  constructor(options) {
    this.session = options.session;
    this.rootKeyMaterial = options.rootKeyMaterial || null;
    this.localProfile = options.localProfile || { name: 'Device', os: 'Web', browser: 'Browser', deviceKind: 'desktop', peerId: '' };
    this.role = options.role || null;
    this.callbacks = options.callbacks || {};

    this.txKey = null;
    this.rxKey = null;
    this.epochId = null;
    this.localSalt = null;
    this.remoteSalt = null;
    this.handshakeDone = false;
    this.peerVerified = false;
    this.preHandshakeQueue = [];
    this.remotePeer = null;

    this.nextFileId = 1;
    this.controlSeq = 1;
    this.lastRemoteControlSeq = 0;
    this.seenIncomingFileIds = new Set();

    this.outboundQueue = Promise.resolve();
    this.controlQueue = Promise.resolve();
    this.inboundQueue = Promise.resolve();

    this.outgoing = new Map();
    this.incoming = new Map();

    this.metrics = {
      framesEncrypted: 0,
      framesDecrypted: 0,
      gcmAuthFailures: 0,
      plaintextBytesSent: 0,
      plaintextBytesReceived: 0,
      wireBytesSent: 0,
      wireBytesReceived: 0,
    };
  }

  emit(name, payload) {
    const fn = this.callbacks[name];
    if (typeof fn === 'function') fn(payload);
  }

  setContext(rootKeyMaterial, role, peerId) {
    if (rootKeyMaterial) this.rootKeyMaterial = rootKeyMaterial;
    if (role) this.role = role;
    if (peerId) this.localProfile.peerId = peerId;
  }

  updateLocalProfile(name) {
    this.localProfile.name = sanitizeDisplayName(name, this.localProfile.name);
    if (this.peerVerified && this.session && this.session.isOpen()) {
      this.sendControl({
        type: MSG.PROFILE,
        name: this.localProfile.name,
      }).catch(() => {});
    }
  }

  getLocalDirection() {
    if (this.role === 'creator') return 0;
    if (this.role === 'joiner') return 1;
    throw new Error('Peer role is not assigned yet.');
  }

  getRemoteDirection() {
    return this.getLocalDirection() === 0 ? 1 : 0;
  }

  isReady() {
    return Boolean(this.peerVerified && this.txKey && this.rxKey && this.session && this.session.isOpen());
  }

  hasActiveTransfers() {
    for (const st of this.outgoing.values()) {
      if (st.status === 'sending' || st.status === 'verifying' || st.status === 'waiting-accept') return true;
    }
    for (const st of this.incoming.values()) {
      if (st.status === 'receiving') return true;
    }
    return false;
  }

  getMetrics() {
    return {
      ...this.metrics,
      bufferedAmount: this.session ? this.session.getBufferedAmount() : 0,
      epochId: this.epochId,
    };
  }

  emitMetrics() {
    this.emit('onMetrics', this.getMetrics());
  }

  /**
   * Called whenever the WebRTC DataChannel opens. Exchanges fresh 32-byte salts
   * so every connection derives independent directional AES-GCM keys via HKDF.
   */
  beginHandshake() {
    this.txKey = null;
    this.rxKey = null;
    this.epochId = null;
    this.remoteSalt = null;
    this.handshakeDone = false;
    this.peerVerified = false;
    this.remotePeer = null;
    this.preHandshakeQueue = [];
    this.nextFileId = 1;
    this.controlSeq = 1;
    this.lastRemoteControlSeq = 0;
    this.seenIncomingFileIds.clear();

    this.localSalt = generateSalt(32);
    const frame = buildHandshakeFrame(this.getLocalDirection(), this.localSalt);
    this.session.send(frame);
  }

  async finishHandshakeIfReady() {
    if (this.handshakeDone || !this.localSalt || !this.remoteSalt || !this.rootKeyMaterial) return;
    const creatorSalt = this.role === 'creator' ? this.localSalt : this.remoteSalt;
    const joinerSalt = this.role === 'creator' ? this.remoteSalt : this.localSalt;

    const derived = await deriveEpochKeys(this.rootKeyMaterial, creatorSalt, joinerSalt, this.role);
    this.txKey = derived.txKey;
    this.rxKey = derived.rxKey;
    this.epochId = derived.epochId;
    this.handshakeDone = true;

    await this.sendControl({
      type: MSG.HELLO,
      peerId: this.localProfile.peerId || '',
      name: this.localProfile.name,
      os: this.localProfile.os,
      browser: this.localProfile.browser,
      deviceKind: this.localProfile.deviceKind,
      saltEcho: bytesToHex(this.remoteSalt),
    });

    const queued = this.preHandshakeQueue.splice(0);
    for (const buf of queued) {
      await this.processEncryptedFrame(buf);
    }
  }

  sendControl(obj) {
    const run = async () => {
      if (!this.txKey) throw new Error('Encrypted session keys are not ready yet.');
      const seq = this.controlSeq++;
      const dir = this.getLocalDirection();
      const frame = await encryptControlFrame(this.txKey, dir, seq, obj);
      this.metrics.framesEncrypted += 1;
      this.metrics.wireBytesSent += frame.byteLength;
      this.session.send(frame);
      this.emitMetrics();
    };
    const next = this.controlQueue.then(run, run);
    this.controlQueue = next.catch(() => {});
    return next;
  }

  enqueueFile(file) {
    const fileId = this.nextFileId++;
    const safeName = sanitizeFilename(file.name);
    const totalChunks = file.size === 0 ? 0 : Math.ceil(file.size / PLAINTEXT_CHUNK_SIZE);

    const state = {
      fileId,
      direction: 'send',
      name: safeName,
      size: file.size,
      mime: file.type || 'application/octet-stream',
      totalChunks,
      bytesTransferred: 0,
      chunksDone: 0,
      startedAt: 0,
      status: 'queued',
      controller: new AbortController(),
      resolveAccept: null,
      rejectAccept: null,
      resolveAck: null,
      rejectAck: null,
    };

    this.outgoing.set(fileId, state);
    this.emit('onOutgoingUpdate', this.snapshotTransfer(state));

    const job = () => this.runOutgoingTransfer(file, state);
    this.outboundQueue = this.outboundQueue.then(job, job).catch(() => {});
    return fileId;
  }

  snapshotTransfer(state) {
    const elapsedMs = state.startedAt ? Math.max(1, performance.now() - state.startedAt) : 0;
    const speedBps = state.startedAt ? (state.bytesTransferred / elapsedMs) * 1000 : 0;
    return {
      fileId: state.fileId,
      direction: state.direction,
      name: state.name,
      size: state.size,
      mime: state.mime,
      totalChunks: state.totalChunks,
      bytesTransferred: state.bytesTransferred,
      chunksDone: state.chunksDone,
      status: state.status,
      speedBps,
      elapsedMs,
      sha256: state.sha256 || null,
      saveMode: state.saveMode || null,
      savedAs: state.savedAs || null,
      error: state.error || null,
    };
  }

  async runOutgoingTransfer(file, state) {
    if (state.controller.signal.aborted) return;

    try {
      if (!this.isReady()) {
        throw new Error('Encrypted peer session is not ready.');
      }

      state.status = 'waiting-accept';
      this.emit('onOutgoingUpdate', this.snapshotTransfer(state));

      const accepted = await new Promise((resolve, reject) => {
        state.resolveAccept = resolve;
        state.rejectAccept = reject;
        const onAbort = () => reject(new Error('Transfer cancelled'));
        state.controller.signal.addEventListener('abort', onAbort, { once: true });

        this.sendControl({
          type: MSG.OFFER,
          fileId: state.fileId,
          name: state.name,
          size: state.size,
          mime: state.mime,
          totalChunks: state.totalChunks,
        }).catch(reject);
      });

      state.resolveAccept = null;
      state.rejectAccept = null;

      if (!accepted) {
        state.status = 'declined';
        this.emit('onOutgoingUpdate', this.snapshotTransfer(state));
        this.outgoing.delete(state.fileId);
        return;
      }

      state.status = 'sending';
      state.startedAt = performance.now();
      this.emit('onOutgoingUpdate', this.snapshotTransfer(state));

      const hasher = await createSHA256();
      hasher.init();

      const localDir = this.getLocalDirection();
      const txKey = this.txKey;
      let offset = 0;
      let lastProgressAt = 0;

      for (let chunkIndex = 0; chunkIndex < state.totalChunks; chunkIndex++) {
        if (state.controller.signal.aborted) {
          throw new Error('Transfer cancelled');
        }

        if (this.session.getBufferedAmount() >= HIGH_WATER_MARK) {
          await this.session.waitForBufferLow(state.controller.signal);
        }

        const end = Math.min(offset + PLAINTEXT_CHUNK_SIZE, file.size);
        const sliceBuffer = await file.slice(offset, end).arrayBuffer();
        const bytes = new Uint8Array(sliceBuffer);
        offset = end;

        hasher.update(bytes);

        const isFinal = chunkIndex === state.totalChunks - 1;
        const wireFrame = await encryptChunkFrame(
          txKey,
          localDir,
          state.fileId,
          chunkIndex,
          state.totalChunks,
          bytes,
          isFinal
        );

        this.session.send(wireFrame);

        this.metrics.framesEncrypted += 1;
        this.metrics.plaintextBytesSent += bytes.byteLength;
        this.metrics.wireBytesSent += wireFrame.byteLength;

        state.bytesTransferred += bytes.byteLength;
        state.chunksDone = chunkIndex + 1;

        const now = performance.now();
        if (isFinal || now - lastProgressAt >= PROGRESS_THROTTLE_MS) {
          lastProgressAt = now;
          this.emit('onOutgoingUpdate', this.snapshotTransfer(state));
          this.emitMetrics();
        }
      }

      const sha256 = hasher.digest('hex');
      state.sha256 = sha256;
      state.status = 'verifying';
      this.emit('onOutgoingUpdate', this.snapshotTransfer(state));

      const ack = await new Promise((resolve, reject) => {
        state.resolveAck = resolve;
        state.rejectAck = reject;
        const onAbort = () => reject(new Error('Transfer cancelled'));
        state.controller.signal.addEventListener('abort', onAbort, { once: true });

        this.sendControl({
          type: MSG.COMPLETE,
          fileId: state.fileId,
          sha256,
          totalBytes: file.size,
          totalChunks: state.totalChunks,
        }).catch(reject);
      });

      state.resolveAck = null;
      state.rejectAck = null;

      if (!ack || !ack.ok) {
        throw new Error((ack && ack.reason) || 'Receiver failed SHA-256 verification.');
      }

      state.status = 'verified';
      this.emit('onOutgoingUpdate', this.snapshotTransfer(state));
      this.emitMetrics();
    } catch (err) {
      const msg = err && err.message ? err.message : 'Send failed';
      state.status = msg === 'Transfer cancelled' ? 'cancelled' : 'error';
      state.error = msg;
      this.emit('onOutgoingUpdate', this.snapshotTransfer(state));
      if (state.status === 'cancelled' && this.isReady()) {
        this.sendControl({ type: MSG.CANCEL, fileId: state.fileId }).catch(() => {});
      }
    } finally {
      state.resolveAccept = null;
      state.rejectAccept = null;
      state.resolveAck = null;
      state.rejectAck = null;
      this.outgoing.delete(state.fileId);
    }
  }

  async acceptIncoming(fileId, fileHandle) {
    const state = this.incoming.get(fileId);
    if (!state || state.status !== 'offered') return;

    try {
      const hasher = await createSHA256();
      hasher.init();
      state.hasher = hasher;

      if (fileHandle) {
        state.writable = await fileHandle.createWritable();
        state.saveMode = 'disk';
        state.savedAs = fileHandle.name || state.name;
      } else {
        state.blobParts = [];
        state.saveMode = 'blob';
        state.savedAs = state.name;
      }

      state.status = 'receiving';
      state.startedAt = performance.now();
      this.emit('onIncomingUpdate', this.snapshotTransfer(state));

      await this.sendControl({ type: MSG.ACCEPT, fileId });
    } catch (err) {
      if (state.writable) {
        await state.writable.abort('Failed to start receive').catch(() => {});
        state.writable = null;
      }
      state.blobParts = null;
      state.status = 'error';
      state.error = err && err.message ? err.message : 'Could not open destination file.';
      this.emit('onIncomingUpdate', this.snapshotTransfer(state));
      this.sendControl({ type: MSG.DECLINE, fileId }).catch(() => {});
      this.incoming.delete(fileId);
    }
  }

  async declineIncoming(fileId) {
    const state = this.incoming.get(fileId);
    if (!state) return;
    state.status = 'declined';
    this.emit('onIncomingUpdate', this.snapshotTransfer(state));
    this.incoming.delete(fileId);
    if (this.isReady()) {
      await this.sendControl({ type: MSG.DECLINE, fileId }).catch(() => {});
    }
  }

  async cancelTransfer(fileId, direction) {
    if (direction === 'send') {
      const out = this.outgoing.get(fileId);
      if (out) {
        out.controller.abort();
        if (out.rejectAccept) out.rejectAccept(new Error('Transfer cancelled'));
        if (out.rejectAck) out.rejectAck(new Error('Transfer cancelled'));
      }
      return;
    }

    const inc = this.incoming.get(fileId);
    if (inc) {
      if (inc.writable) {
        await inc.writable.abort('Cancelled by receiver').catch(() => {});
        inc.writable = null;
      }
      inc.blobParts = null;
      inc.status = 'cancelled';
      this.emit('onIncomingUpdate', this.snapshotTransfer(inc));
      this.incoming.delete(fileId);
      if (this.isReady()) {
        await this.sendControl({ type: MSG.CANCEL, fileId }).catch(() => {});
      }
    }
  }

  handleWireMessage(rawBuffer) {
    this.inboundQueue = this.inboundQueue
      .then(() => this.processWireMessage(rawBuffer))
      .catch((err) => {
        this.emit('onError', err);
      });
    return this.inboundQueue;
  }

  async processWireMessage(rawBuffer) {
    if (!rawBuffer) return;

    const frameType = peekFrameType(rawBuffer);
    if (frameType === FRAME_HANDSHAKE) {
      if (this.handshakeDone) {
        throw new Error('Rejected unexpected re-handshake frame.');
      }
      const parsed = parseHandshakeFrame(rawBuffer);
      if (parsed.directionByte !== this.getRemoteDirection()) {
        throw new Error('Rejected handshake with unexpected role direction.');
      }
      this.remoteSalt = parsed.salt;
      await this.finishHandshakeIfReady();
      return;
    }

    if (!this.handshakeDone || !this.rxKey) {
      if (this.preHandshakeQueue.length < 4) {
        this.preHandshakeQueue.push(rawBuffer);
      }
      return;
    }

    await this.processEncryptedFrame(rawBuffer);
  }

  async processEncryptedFrame(rawBuffer) {
    const wireBytes = rawBuffer.byteLength || 0;
    this.metrics.wireBytesReceived += wireBytes;

    let decoded;
    try {
      decoded = await decryptFrame(this.rxKey, this.getRemoteDirection(), rawBuffer);
    } catch (err) {
      this.metrics.gcmAuthFailures += 1;
      this.emitMetrics();
      const reason = 'AES-GCM authentication failed (wrong #k= key or tampered frame).';
      if (!this.peerVerified) {
        this.emit('onSecurityFailure', new Error(reason));
        return;
      }
      throw new Error(reason + ' ' + (err && err.message ? err.message : ''));
    }

    this.metrics.framesDecrypted += 1;

    if (decoded.kind === 'control') {
      if (decoded.seq <= this.lastRemoteControlSeq) {
        throw new Error('Rejected replayed control frame.');
      }
      this.lastRemoteControlSeq = decoded.seq;
      await this.handleControl(decoded.message);
      this.emitMetrics();
      return;
    }

    if (!this.peerVerified) {
      throw new Error('Rejected data frame before key confirmation completed.');
    }
    await this.handleDataChunk(decoded);
  }

  async handleControl(msg) {
    if (!msg || typeof msg.type !== 'string') return;

    if (msg.type === MSG.HELLO) {
      if (this.peerVerified) {
        throw new Error('Duplicate peer-hello frame rejected.');
      }
      const expectedEcho = this.localSalt ? bytesToHex(this.localSalt) : '';
      if (!expectedEcho || msg.saltEcho !== expectedEcho) {
        this.metrics.gcmAuthFailures += 1;
        this.emit('onSecurityFailure', new Error('Key confirmation failed (possible signaling MITM).'));
        return;
      }
      this.peerVerified = true;
      this.remotePeer = {
        peerId: typeof msg.peerId === 'string' ? msg.peerId.slice(0, 12) : '',
        name: sanitizeDisplayName(msg.name, 'Remote Device'),
        os: typeof msg.os === 'string' ? msg.os.slice(0, 20) : 'Web',
        browser: typeof msg.browser === 'string' ? msg.browser.slice(0, 20) : 'Browser',
        deviceKind: typeof msg.deviceKind === 'string' ? msg.deviceKind.slice(0, 16) : 'desktop',
        role: this.role === 'creator' ? 'joiner' : 'creator',
      };
      this.emit('onPeerVerified', { peer: this.remotePeer, epochId: this.epochId });
      return;
    }

    if (!this.peerVerified) {
      throw new Error('Rejected control message before peer key confirmation.');
    }

    if (msg.type === MSG.PROFILE && this.remotePeer) {
      this.remotePeer.name = sanitizeDisplayName(msg.name, this.remotePeer.name);
      this.emit('onPeerUpdated', { peer: this.remotePeer });
      return;
    }

    if (msg.type === MSG.OFFER) {
      const fileId = Number(msg.fileId);
      const size = Number(msg.size);
      const totalChunks = Number(msg.totalChunks);
      const expectedChunks = size === 0 ? 0 : Math.ceil(size / PLAINTEXT_CHUNK_SIZE);

      if (
        !Number.isSafeInteger(fileId) ||
        fileId <= 0 ||
        this.seenIncomingFileIds.has(fileId) ||
        !Number.isSafeInteger(size) ||
        size < 0 ||
        totalChunks !== expectedChunks
      ) {
        this.emit('onError', new Error('Rejected invalid or replayed file offer.'));
        return;
      }

      this.seenIncomingFileIds.add(fileId);

      const state = {
        fileId,
        direction: 'receive',
        name: sanitizeFilename(msg.name),
        size,
        mime: typeof msg.mime === 'string' ? msg.mime : 'application/octet-stream',
        totalChunks,
        bytesTransferred: 0,
        chunksDone: 0,
        nextChunkIndex: 0,
        startedAt: 0,
        lastProgressAt: 0,
        status: 'offered',
        hasher: null,
        writable: null,
        blobParts: null,
        saveMode: null,
        savedAs: null,
        sha256: null,
        error: null,
      };

      this.incoming.set(fileId, state);
      this.emit('onIncomingOffer', this.snapshotTransfer(state));
      return;
    }

    if (msg.type === MSG.ACCEPT) {
      const out = this.outgoing.get(Number(msg.fileId));
      if (out && out.resolveAccept) out.resolveAccept(true);
      return;
    }

    if (msg.type === MSG.DECLINE) {
      const out = this.outgoing.get(Number(msg.fileId));
      if (out && out.resolveAccept) out.resolveAccept(false);
      return;
    }

    if (msg.type === MSG.CANCEL) {
      const fid = Number(msg.fileId);
      const out = this.outgoing.get(fid);
      if (out) {
        out.controller.abort();
        if (out.rejectAccept) out.rejectAccept(new Error('Peer cancelled transfer'));
        if (out.rejectAck) out.rejectAck(new Error('Peer cancelled transfer'));
      }
      const inc = this.incoming.get(fid);
      if (inc) {
        if (inc.writable) {
          await inc.writable.abort('Sender cancelled transfer').catch(() => {});
          inc.writable = null;
        }
        inc.blobParts = null;
        inc.status = 'cancelled';
        this.emit('onIncomingUpdate', this.snapshotTransfer(inc));
        this.incoming.delete(fid);
      }
      return;
    }

    if (msg.type === MSG.COMPLETE) {
      await this.finalizeIncoming(Number(msg.fileId), msg);
      return;
    }

    if (msg.type === MSG.ACK) {
      const out = this.outgoing.get(Number(msg.fileId));
      if (out && out.resolveAck) {
        out.resolveAck({ ok: Boolean(msg.ok), sha256: msg.sha256 || null, reason: msg.reason || null });
      }
    }
  }

  async handleDataChunk(frame) {
    const state = this.incoming.get(frame.fileId);
    if (!state || state.status !== 'receiving') {
      throw new Error('Unexpected data chunk for inactive fileId ' + frame.fileId);
    }

    const expectedFinal = frame.chunkIndex === state.totalChunks - 1;
    if (
      frame.totalChunks !== state.totalChunks ||
      frame.chunkIndex !== state.nextChunkIndex ||
      frame.isFinal !== expectedFinal ||
      state.bytesTransferred + frame.plaintext.byteLength > state.size
    ) {
      await this.failIncoming(state, 'Integrity violation: chunk sequence or size mismatch.');
      return;
    }

    try {
      state.hasher.update(frame.plaintext);

      if (state.writable) {
        await state.writable.write(frame.plaintext);
      } else {
        state.blobParts.push(frame.plaintext);
      }

      state.nextChunkIndex += 1;
      state.chunksDone = state.nextChunkIndex;
      state.bytesTransferred += frame.plaintext.byteLength;
      this.metrics.plaintextBytesReceived += frame.plaintext.byteLength;

      const now = performance.now();
      if (frame.isFinal || now - state.lastProgressAt >= PROGRESS_THROTTLE_MS) {
        state.lastProgressAt = now;
        this.emit('onIncomingUpdate', this.snapshotTransfer(state));
        this.emitMetrics();
      }
    } catch (err) {
      await this.failIncoming(state, err && err.message ? err.message : 'Write failed');
    }
  }

  async finalizeIncoming(fileId, meta) {
    const state = this.incoming.get(fileId);
    if (!state || state.status !== 'receiving') return;

    if (state.nextChunkIndex !== state.totalChunks || state.bytesTransferred !== state.size) {
      await this.failIncoming(state, 'Incomplete transfer: missing chunks or bytes.');
      return;
    }

    const actualHash = state.hasher.digest('hex');
    const expectedHash = typeof meta.sha256 === 'string' ? meta.sha256.toLowerCase() : '';
    state.sha256 = actualHash;

    if (!expectedHash || actualHash !== expectedHash) {
      await this.failIncoming(state, 'SHA-256 mismatch (expected ' + expectedHash.slice(0, 10) + '…)');
      await this.sendControl({
        type: MSG.ACK,
        fileId,
        ok: false,
        sha256: actualHash,
        reason: 'SHA-256 mismatch',
      }).catch(() => {});
      return;
    }

    try {
      let retainBlob = null;
      if (state.writable) {
        await state.writable.close();
        state.writable = null;
      } else {
        const blob = new Blob(state.blobParts, { type: state.mime });
        state.blobParts = null;
        triggerBlobDownload(blob, state.name);
        if (state.size <= BLOB_RETAIN_COPY_MAX) {
          retainBlob = blob;
        }
      }

      state.status = 'verified';
      await this.sendControl({ type: MSG.ACK, fileId, ok: true, sha256: actualHash }).catch(() => {});
      this.emit('onIncomingUpdate', {
        ...this.snapshotTransfer(state),
        blob: retainBlob,
      });
      this.emitMetrics();
    } catch (err) {
      await this.failIncoming(state, err && err.message ? err.message : 'Failed to finalize file.');
    } finally {
      this.incoming.delete(fileId);
    }
  }

  async failIncoming(state, reason) {
    if (state.writable) {
      await state.writable.abort(reason).catch(() => {});
      state.writable = null;
    }
    state.blobParts = null;
    state.status = 'error';
    state.error = reason;
    this.emit('onIncomingUpdate', this.snapshotTransfer(state));
    this.incoming.delete(state.fileId);
    if (this.isReady()) {
      await this.sendControl({ type: MSG.CANCEL, fileId: state.fileId }).catch(() => {});
    }
  }

  async resetAll(reason) {
    const msg = reason || 'Peer disconnected';
    this.txKey = null;
    this.rxKey = null;
    this.epochId = null;
    this.handshakeDone = false;
    this.peerVerified = false;
    this.remotePeer = null;
    this.preHandshakeQueue = [];

    for (const out of this.outgoing.values()) {
      out.controller.abort();
      if (out.rejectAccept) out.rejectAccept(new Error(msg));
      if (out.rejectAck) out.rejectAck(new Error(msg));
    }
    this.outgoing.clear();

    for (const inc of this.incoming.values()) {
      if (inc.writable) {
        await inc.writable.abort(msg).catch(() => {});
        inc.writable = null;
      }
      inc.blobParts = null;
      inc.status = 'error';
      inc.error = msg;
      this.emit('onIncomingUpdate', this.snapshotTransfer(inc));
    }
    this.incoming.clear();
  }
}

export function triggerBlobDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}