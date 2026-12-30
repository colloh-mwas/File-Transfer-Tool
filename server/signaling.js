import http from 'node:http';
import { randomBytes } from 'node:crypto';
import { WebSocketServer, WebSocket } from 'ws';

const PORT = Number(process.env.PORT || 3001);
const HOST = process.env.HOST || '0.0.0.0';
const MAX_PAYLOAD_BYTES = 64 * 1024;
const MAX_ROOM_SIZE = 2;
const MAX_ROOMS = 2000;
const MAX_CONNS_PER_IP = 25;
const RATE_WINDOW_MS = 5000;
const RATE_MAX_MSGS = 45;
const ROOM_ID_RE = /^[a-zA-Z0-9_-]{6,32}$/;
const ALLOWED_RELAY_TYPES = new Set(['offer', 'answer', 'ice', 'bye']);

const allowedOrigins = (process.env.ALLOWED_ORIGINS || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

const rooms = new Map();
const ipCounts = new Map();

function safeSend(ws, msg) {
  if (ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(msg));
  }
}

function makeShortId() {
  return randomBytes(3).toString('hex').toUpperCase();
}

function removeFromRoom(ws) {
  const roomId = ws.roomId;
  if (!roomId) return;
  const peers = rooms.get(roomId);
  if (!peers) {
    ws.roomId = null;
    ws.role = null;
    return;
  }

  peers.delete(ws);
  ws.roomId = null;
  ws.role = null;

  if (peers.size === 0) {
    rooms.delete(roomId);
  } else {
    for (const peer of peers) {
      safeSend(peer, { type: 'peer-left', peerCount: peers.size });
    }
  }
}

function isOriginAllowed(origin) {
  if (allowedOrigins.length === 0) return true;
  if (!origin) return false;
  return allowedOrigins.includes(origin);
}

const server = http.createServer((req, res) => {
  if (req.method === 'GET' && req.url === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify({ ok: true, rooms: rooms.size, clients: wss.clients.size }));
    return;
  }
  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('Not found');
});

const wss = new WebSocketServer({
  noServer: true,
  maxPayload: MAX_PAYLOAD_BYTES,
});

server.on('upgrade', (req, socket, head) => {
  if (!isOriginAllowed(req.headers.origin)) {
    socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
    socket.destroy();
    return;
  }

  const ip = req.socket.remoteAddress || 'unknown';
  const count = ipCounts.get(ip) || 0;
  if (count >= MAX_CONNS_PER_IP) {
    socket.write('HTTP/1.1 429 Too Many Requests\r\n\r\n');
    socket.destroy();
    return;
  }

  wss.handleUpgrade(req, socket, head, (ws) => {
    ws.clientIp = ip;
    ipCounts.set(ip, count + 1);
    wss.emit('connection', ws, req);
  });
});

function releaseIp(ws) {
  const ip = ws.clientIp;
  if (!ip) return;
  const next = (ipCounts.get(ip) || 1) - 1;
  if (next <= 0) ipCounts.delete(ip);
  else ipCounts.set(ip, next);
  ws.clientIp = null;
}

wss.on('connection', (ws) => {
  ws.isAlive = true;
  ws.roomId = null;
  ws.role = null;
  ws.peerId = makeShortId();
  ws.rateWindowStart = Date.now();
  ws.rateCount = 0;

  ws.on('pong', () => {
    ws.isAlive = true;
  });

  ws.on('message', (raw, isBinary) => {
    const now = Date.now();
    if (now - ws.rateWindowStart > RATE_WINDOW_MS) {
      ws.rateWindowStart = now;
      ws.rateCount = 0;
    }
    ws.rateCount += 1;
    if (ws.rateCount > RATE_MAX_MSGS) {
      ws.close(1008, 'Rate limit exceeded');
      return;
    }

    if (isBinary) {
      ws.close(1003, 'Text signaling frames only');
      return;
    }

    let msg;
    try {
      msg = JSON.parse(raw.toString('utf8'));
    } catch {
      safeSend(ws, { type: 'error', reason: 'Invalid JSON' });
      return;
    }

    if (!msg || typeof msg.type !== 'string') return;

    if (msg.type === 'join') {
      const roomId = typeof msg.roomId === 'string' ? msg.roomId.trim() : '';
      if (!ROOM_ID_RE.test(roomId)) {
        safeSend(ws, { type: 'error', reason: 'Invalid room ID' });
        return;
      }

      if (ws.roomId && ws.roomId !== roomId) {
        removeFromRoom(ws);
      }

      let peers = rooms.get(roomId);
      if (peers && peers.has(ws)) {
        safeSend(ws, {
          type: 'joined',
          roomId,
          role: ws.role,
          peerId: ws.peerId,
          peerCount: peers.size,
        });
        return;
      }

      if (!peers) {
        if (rooms.size >= MAX_ROOMS) {
          safeSend(ws, { type: 'error', reason: 'Server room capacity reached' });
          return;
        }
        peers = new Set();
        rooms.set(roomId, peers);
      }

      if (peers.size >= MAX_ROOM_SIZE) {
        safeSend(ws, { type: 'room-full' });
        return;
      }

      // Assign whichever role is currently vacant so creator/joiner never collide.
      const existingRoles = new Set();
      for (const peer of peers) existingRoles.add(peer.role);
      const role = existingRoles.has('creator') ? 'joiner' : 'creator';

      ws.roomId = roomId;
      ws.role = role;
      peers.add(ws);

      safeSend(ws, {
        type: 'joined',
        roomId,
        role,
        peerId: ws.peerId,
        peerCount: peers.size,
      });

      if (peers.size === 2) {
        for (const peer of peers) {
          safeSend(peer, {
            type: 'peer-ready',
            role: peer.role,
            initiator: peer.role === 'creator',
            peerCount: peers.size,
          });
        }
      }
      return;
    }

    if (!ws.roomId || !ALLOWED_RELAY_TYPES.has(msg.type)) return;

    const payload = msg.payload ?? null;
    if (payload !== null && (typeof payload !== 'object' || Array.isArray(payload))) return;

    const peers = rooms.get(ws.roomId);
    if (!peers) return;

    for (const peer of peers) {
      if (peer !== ws) {
        safeSend(peer, { type: msg.type, payload });
      }
    }
  });

  ws.on('close', () => {
    removeFromRoom(ws);
    releaseIp(ws);
  });

  ws.on('error', () => {
    removeFromRoom(ws);
    releaseIp(ws);
  });
});

const heartbeat = setInterval(() => {
  for (const ws of wss.clients) {
    if (!ws.isAlive) {
      ws.terminate();
      continue;
    }
    ws.isAlive = false;
    ws.ping();
  }
}, 25000);

function shutdown() {
  clearInterval(heartbeat);
  for (const ws of wss.clients) {
    try {
      ws.close(1001, 'Server shutting down');
    } catch {
      ws.terminate();
    }
  }
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 3000).unref();
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

server.listen(PORT, HOST, () => {
  console.log('CipherDrop signaling relay listening on ws://' + HOST + ':' + PORT + ' (health: /health, zero file storage)');
});