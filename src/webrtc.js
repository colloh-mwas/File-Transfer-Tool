import { DATA_CHANNEL_LABEL, LOW_WATER_MARK } from './protocol.js';

export const DEFAULT_ICE_SERVERS = [
  { urls: 'stun:stun.l.google.com:19302' },
];

export function defaultSignalUrl() {
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return proto + '//' + window.location.host + '/ws';
}

export function buildIceServers(turnConfig) {
  const servers = [...DEFAULT_ICE_SERVERS];
  if (turnConfig && typeof turnConfig.url === 'string' && /^(turns?|stuns?):/i.test(turnConfig.url.trim())) {
    const entry = { urls: turnConfig.url.trim() };
    if (turnConfig.username) entry.username = String(turnConfig.username);
    if (turnConfig.credential) entry.credential = String(turnConfig.credential);
    servers.push(entry);
  }
  return servers;
}

export class WebRTCSession {
  constructor(options) {
    this.roomId = options.roomId;
    this.signalUrl = options.signalUrl || defaultSignalUrl();
    this.iceServers = options.iceServers || DEFAULT_ICE_SERVERS;
    this.callbacks = options.callbacks || {};

    this.ws = null;
    this.pc = null;
    this.channel = null;
    this.role = null;
    this.peerId = null;
    this.peerCount = 0;
    this.closed = false;
    this.remoteDescriptionSet = false;
    this.pendingRemoteCandidates = [];
    this.bufferWaiters = new Set();

    this.reconnectTimer = null;
    this.reconnectAttempts = 0;
    this.iceRestartAttempted = false;
  }

  emit(name, payload) {
    const fn = this.callbacks[name];
    if (typeof fn === 'function') fn(payload);
  }

  setIceServers(servers) {
    this.iceServers = Array.isArray(servers) && servers.length > 0 ? servers : DEFAULT_ICE_SERVERS;
  }

  connect() {
    if (this.closed) return;
    clearTimeout(this.reconnectTimer);

    if (this.ws && (this.ws.readyState === WebSocket.OPEN || this.ws.readyState === WebSocket.CONNECTING)) {
      return;
    }

    this.emit('onState', { stage: 'signaling-connecting' });

    const ws = new WebSocket(this.signalUrl);
    this.ws = ws;

    ws.addEventListener('open', () => {
      if (this.closed || this.ws !== ws) return;
      this.reconnectAttempts = 0;
      this.emit('onState', { stage: 'signaling-open' });
      if (!this.isOpen()) {
        this.sendSignal('join', { roomId: this.roomId });
      }
    });

    ws.addEventListener('message', (event) => {
      if (this.closed || this.ws !== ws || typeof event.data !== 'string') return;
      let msg;
      try {
        msg = JSON.parse(event.data);
      } catch {
        return;
      }
      this.handleSignal(msg).catch((err) => {
        this.emit('onError', err);
      });
    });

    ws.addEventListener('close', () => {
      if (this.closed || this.ws !== ws) return;
      this.ws = null;
      this.emit('onState', { stage: 'signaling-closed' });
      this.scheduleSignalReconnect();
    });

    ws.addEventListener('error', () => {
      if (this.closed || this.ws !== ws) return;
      if (!this.isOpen()) {
        this.emit('onError', new Error('Signaling relay unreachable (' + this.signalUrl + ')'));
      }
    });
  }

  scheduleSignalReconnect() {
    if (this.closed) return;
    clearTimeout(this.reconnectTimer);
    const delay = Math.min(15000, 1000 * Math.pow(2, Math.min(this.reconnectAttempts, 4)));
    this.reconnectAttempts += 1;
    this.reconnectTimer = setTimeout(() => {
      if (!this.closed) this.connect();
    }, delay);
  }

  sendSignal(type, fields) {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
    const msg = type === 'join'
      ? { type: 'join', roomId: fields.roomId }
      : { type, payload: fields.payload ?? null };
    this.ws.send(JSON.stringify(msg));
  }

  async handleSignal(msg) {
    if (!msg || typeof msg.type !== 'string') return;

    if (msg.type === 'joined') {
      this.role = msg.role;
      this.peerId = msg.peerId || null;
      this.peerCount = Number(msg.peerCount) || 1;
      this.emit('onJoined', {
        roomId: msg.roomId,
        role: this.role,
        peerId: this.peerId,
        peerCount: this.peerCount,
      });
      if (this.peerCount === 1) {
        this.emit('onState', { stage: 'waiting-for-peer', role: this.role });
      }
      return;
    }

    if (msg.type === 'peer-ready') {
      if (msg.role) this.role = msg.role;
      this.peerCount = Number(msg.peerCount) || 2;
      this.iceRestartAttempted = false;
      this.destroyPeer('renegotiating');
      this.emit('onState', { stage: 'connecting-p2p', initiator: Boolean(msg.initiator), peerCount: this.peerCount });
      this.createPeerConnection();

      if (msg.initiator) {
        const dc = this.pc.createDataChannel(DATA_CHANNEL_LABEL, { ordered: true });
        this.attachDataChannel(dc);
        const offer = await this.pc.createOffer();
        await this.pc.setLocalDescription(offer);
        this.sendSignal('offer', { payload: this.pc.localDescription });
      }
      return;
    }

    if (msg.type === 'offer') {
      if (!msg.payload) return;
      if (!this.pc) this.createPeerConnection();
      await this.pc.setRemoteDescription(new RTCSessionDescription(msg.payload));
      this.remoteDescriptionSet = true;
      await this.flushRemoteCandidates();
      const answer = await this.pc.createAnswer();
      await this.pc.setLocalDescription(answer);
      this.sendSignal('answer', { payload: this.pc.localDescription });
      return;
    }

    if (msg.type === 'answer') {
      if (!msg.payload || !this.pc) return;
      await this.pc.setRemoteDescription(new RTCSessionDescription(msg.payload));
      this.remoteDescriptionSet = true;
      await this.flushRemoteCandidates();
      return;
    }

    if (msg.type === 'ice') {
      if (!msg.payload) return;
      if (!this.pc || !this.remoteDescriptionSet) {
        this.pendingRemoteCandidates.push(msg.payload);
        return;
      }
      try {
        await this.pc.addIceCandidate(new RTCIceCandidate(msg.payload));
      } catch {
        // Ignore stale candidates after pair selection.
      }
      return;
    }

    if (msg.type === 'peer-left' || msg.type === 'bye') {
      this.peerCount = typeof msg.peerCount === 'number' ? msg.peerCount : 1;
      this.destroyPeer('peer-left');
      this.emit('onPeerLeft', { role: this.role, peerCount: this.peerCount });
      this.emit('onState', { stage: 'waiting-for-peer', role: this.role, peerCount: this.peerCount });
      return;
    }

    if (msg.type === 'room-full') {
      this.emit('onRoomFull', { roomId: this.roomId });
      this.emit('onState', { stage: 'room-full' });
      return;
    }

    if (msg.type === 'error') {
      this.emit('onError', new Error(msg.reason || 'Signaling error'));
    }
  }

  createPeerConnection() {
    const pc = new RTCPeerConnection({ iceServers: this.iceServers });
    this.pc = pc;
    this.remoteDescriptionSet = false;
    this.pendingRemoteCandidates = [];

    pc.addEventListener('icecandidate', (event) => {
      if (this.closed || this.pc !== pc || !event.candidate) return;
      this.sendSignal('ice', { payload: event.candidate.toJSON() });
    });

    pc.addEventListener('connectionstatechange', () => {
      if (this.closed || this.pc !== pc) return;
      this.emit('onState', { stage: 'p2p-' + pc.connectionState, connectionState: pc.connectionState });
    });

    pc.addEventListener('iceconnectionstatechange', () => {
      if (this.closed || this.pc !== pc) return;
      if (pc.iceConnectionState === 'failed') {
        if (this.role === 'creator' && !this.iceRestartAttempted && this.ws && this.ws.readyState === WebSocket.OPEN) {
          this.iceRestartAttempted = true;
          this.attemptIceRestart(pc).catch(() => {
            this.emit('onError', new Error('ICE failed. Cross-network strict NATs need a TURN server.'));
          });
        } else if (!this.iceRestartAttempted) {
          this.emit('onError', new Error('ICE connection failed. Strict NATs may require a TURN server.'));
        }
      }
    });

    pc.addEventListener('datachannel', (event) => {
      if (this.closed || this.pc !== pc) return;
      this.attachDataChannel(event.channel);
    });
  }

  async attemptIceRestart(pc) {
    const offer = await pc.createOffer({ iceRestart: true });
    if (this.pc !== pc || this.closed) return;
    await pc.setLocalDescription(offer);
    this.sendSignal('offer', { payload: pc.localDescription });
  }

  attachDataChannel(channel) {
    this.channel = channel;
    channel.binaryType = 'arraybuffer';
    channel.bufferedAmountLowThreshold = LOW_WATER_MARK;

    channel.addEventListener('open', () => {
      if (this.channel !== channel) return;
      channel.bufferedAmountLowThreshold = LOW_WATER_MARK;
      this.emit('onChannelOpen', { role: this.role, maxMessageSize: this.getMaxMessageSize() });
      this.emit('onState', { stage: 'handshaking', role: this.role });
    });

    channel.addEventListener('message', (event) => {
      if (this.channel !== channel) return;
      this.emit('onChannelMessage', event.data);
    });

    channel.addEventListener('bufferedamountlow', () => {
      if (this.channel !== channel) return;
      this.resolveBufferWaiters();
      this.emit('onBufferedAmountLow', { bufferedAmount: channel.bufferedAmount });
    });

    channel.addEventListener('close', () => {
      if (this.channel !== channel) return;
      this.rejectBufferWaiters(new Error('DataChannel closed'));
      this.emit('onChannelClose', { role: this.role });
    });

    channel.addEventListener('error', (event) => {
      if (this.channel !== channel) return;
      this.emit('onError', event.error || new Error('DataChannel error'));
    });
  }

  async flushRemoteCandidates() {
    if (!this.pc || this.pendingRemoteCandidates.length === 0) return;
    const queued = this.pendingRemoteCandidates.splice(0);
    for (const candidate of queued) {
      try {
        await this.pc.addIceCandidate(new RTCIceCandidate(candidate));
      } catch {
        // Ignore stale candidates.
      }
    }
  }

  isOpen() {
    return Boolean(this.channel && this.channel.readyState === 'open');
  }

  getBufferedAmount() {
    return this.channel ? this.channel.bufferedAmount : 0;
  }

  getMaxMessageSize() {
    if (this.pc && this.pc.sctp && typeof this.pc.sctp.maxMessageSize === 'number') {
      return this.pc.sctp.maxMessageSize;
    }
    return null;
  }

  send(arrayBuffer) {
    if (!this.isOpen()) {
      throw new Error('Cannot send: peer DataChannel is not open.');
    }
    this.channel.send(arrayBuffer);
  }

  waitForBufferLow(signal) {
    if (!this.isOpen()) {
      return Promise.reject(new Error('DataChannel is not open.'));
    }
    if (this.channel.bufferedAmount <= LOW_WATER_MARK) {
      return Promise.resolve();
    }
    if (signal && signal.aborted) {
      return Promise.reject(new Error('Transfer cancelled'));
    }

    return new Promise((resolve, reject) => {
      const waiter = { resolve: null, reject: null };
      let pollId = null;

      const cleanup = () => {
        if (pollId) clearInterval(pollId);
        this.bufferWaiters.delete(waiter);
        if (signal) signal.removeEventListener('abort', onAbort);
      };

      const onAbort = () => {
        cleanup();
        reject(new Error('Transfer cancelled'));
      };

      waiter.resolve = () => {
        cleanup();
        resolve();
      };
      waiter.reject = (err) => {
        cleanup();
        reject(err);
      };

      this.bufferWaiters.add(waiter);
      if (signal) signal.addEventListener('abort', onAbort, { once: true });

      // Fallback poll in case a mobile WebView drops bufferedamountlow.
      pollId = setInterval(() => {
        if (!this.isOpen()) {
          waiter.reject(new Error('DataChannel closed'));
          return;
        }
        if (this.channel.bufferedAmount <= LOW_WATER_MARK) {
          waiter.resolve();
        }
      }, 60);
    });
  }

  resolveBufferWaiters() {
    const list = Array.from(this.bufferWaiters);
    this.bufferWaiters.clear();
    for (const w of list) w.resolve();
  }

  rejectBufferWaiters(err) {
    const list = Array.from(this.bufferWaiters);
    this.bufferWaiters.clear();
    for (const w of list) w.reject(err);
  }

  async getTelemetry() {
    const base = {
      connected: this.isOpen(),
      bufferedAmount: this.getBufferedAmount(),
      maxMessageSize: this.getMaxMessageSize(),
      localCandidateType: null,
      remoteCandidateType: null,
      protocol: null,
      rttMs: null,
      bytesSent: 0,
      bytesReceived: 0,
    };

    if (!this.pc) return base;

    try {
      const report = await this.pc.getStats();
      let selectedPair = null;

      report.forEach((stat) => {
        if (stat.type === 'transport' && stat.selectedCandidatePairId) {
          const pair = report.get(stat.selectedCandidatePairId);
          if (pair) selectedPair = pair;
        }
      });

      if (!selectedPair) {
        report.forEach((stat) => {
          if (stat.type === 'candidate-pair' && stat.state === 'succeeded' && stat.nominated) {
            selectedPair = stat;
          }
        });
      }

      if (selectedPair) {
        base.bytesSent = selectedPair.bytesSent || 0;
        base.bytesReceived = selectedPair.bytesReceived || 0;
        if (typeof selectedPair.currentRoundTripTime === 'number') {
          base.rttMs = Math.round(selectedPair.currentRoundTripTime * 1000);
        }
        const localCand = selectedPair.localCandidateId ? report.get(selectedPair.localCandidateId) : null;
        const remoteCand = selectedPair.remoteCandidateId ? report.get(selectedPair.remoteCandidateId) : null;
        if (localCand) {
          base.localCandidateType = localCand.candidateType || null;
          base.protocol = localCand.protocol || null;
        }
        if (remoteCand) {
          base.remoteCandidateType = remoteCand.candidateType || null;
        }
      }
    } catch {
      // Ignore transient stats errors while closing.
    }

    return base;
  }

  destroyPeer(reason) {
    this.rejectBufferWaiters(new Error(reason || 'Peer disconnected'));

    if (this.channel) {
      try {
        this.channel.close();
      } catch {
        // Ignore close errors.
      }
      this.channel = null;
    }

    if (this.pc) {
      try {
        this.pc.close();
      } catch {
        // Ignore close errors.
      }
      this.pc = null;
    }

    this.remoteDescriptionSet = false;
    this.pendingRemoteCandidates = [];
  }

  close() {
    if (this.closed) return;
    this.closed = true;
    clearTimeout(this.reconnectTimer);
    try {
      this.sendSignal('bye', { payload: null });
    } catch {
      // Ignore shutdown send errors.
    }
    this.destroyPeer('Session closed');
    if (this.ws) {
      try {
        this.ws.close();
      } catch {
        // Ignore close errors.
      }
      this.ws = null;
    }
  }
}