# CipherDrop

**Zero-server, end-to-end encrypted peer-to-peer file transfer powered by WebRTC DataChannels, QR code pairing, HKDF-derived AES-GCM-256 keys, and streaming SHA-256 verification.**

CipherDrop moves files directly between browsers (phone ↔ laptop or desktop ↔ desktop) over an encrypted WebRTC DataChannel. A lightweight Node.js WebSocket server handles room signaling only—it never sees the encryption key, peer names, file metadata, or file bytes.

---

## Screenshots

### Pairing Dashboard & Telemetry
![CipherDrop dashboard showing QR pairing, connected peers counter, and live WebRTC/crypto telemetry](screenshots/dahboard.png.png)

### Verified Encrypted Transfer
![CipherDrop displaying a completed file transfer with SHA-256 verification](screenshots/succesful-transfer.png)

---

## Architecture

```text
  [Laptop] ──QR URL: https://<host>/?r=<roomId>#k=<base64urlKey>──> [Phone]
     │                                                                 │
     │   (1) WSS signaling only: SDP offer/answer + ICE candidates     │
     │       (server NEVER sees #k= fragment, names, or file bytes)    │
     └────────────────> [Node.js ws signaling relay] <─────────────────┘
                                │ (idle once P2P opens)
     ┌──────────────────────────┴──────────────────────────────────────┐
     │   (2) Direct WebRTC DataChannel ("cipherdrop", ordered)         │
     │       • Fresh 32 B CSPRNG salt exchange + HKDF-SHA-256 subkeys  │
     │       • Key confirmation via saltEcho before any file transfer  │
     │       • 16,000 B plaintext + 16 B AAD header + 16 B GCM tag     │
     │         = 16,032 B wire frame (inside 16 KiB SCTP limit)        │
     │       • 512 KiB / 128 KiB bufferedAmountLow backpressure        │
     │       • Incremental SHA-256 via hash-wasm (flat tab memory)     │
     └─────────────────────────────────────────────────────────────────┘
```

---

## Key Features

* **QR Pairing with Key Isolation:** Generates a 256-bit root key placed strictly in the URL hash fragment (`#k=`). Browsers never transmit URL fragments in HTTP requests or signaling messages.
* **Per-Connection HKDF Subkeys (`v2` Handshake):** Whenever a DataChannel opens or reconnects, both peers exchange fresh 32-byte CSPRNG salts and derive independent, non-extractable directional `AES-GCM-256` keys (`txKey` / `rxKey`), eliminating IV reuse across reconnects.
* **Multi-Layer Incoming File Alerts:** Alerts receivers waiting to approve a transfer with a pulsing top action bar, flashing tab title, high-contrast bottom toast with a **Review & Accept** button, optional Web Audio chime (with mute toggle), mobile vibration, and opt-in Desktop Notifications.
* **Connected Devices Directory:** Live `1 / 2` / `2 / 2` peer counter opens a popover showing editable display names, short IDs, browser/OS, role, and cryptographic epoch ID—all exchanged inside the encrypted channel.
* **Extension-Safe Disk Streaming:** Uses `window.showSaveFilePicker()` with explicit MIME/extension `types` filters (`startIn: 'downloads'`) on Chromium browsers so Windows/macOS save dialogs keep original file extensions intact. Falls back cleanly to `Blob` downloads on Firefox and Safari/iOS.
* **Flat-Memory Large Transfers:** Slices files `16,000` bytes at a time, applies `512 KiB` high / `128 KiB` low `bufferedAmount` backpressure (with a 60 ms fallback poll for mobile WebViews), and hashes incrementally with `hash-wasm`.
* **Live Link & Crypto Telemetry HUD:** Displays active ICE path (`host`, `srflx`, `relay`), transport protocol, RTT, outbound buffer fill, encrypted/decrypted frame counts, GCM authentication failures, wire bytes (Tx/Rx), and negotiated `sctp.maxMessageSize` vs. the `16,032 B` frame ceiling.
* **Day-to-Day Ergonomics:** Full-window drag-and-drop (with folder-skip warning), `Ctrl+V` paste-to-send for screenshots/clipboard files, Screen Wake Lock during active transfers, `beforeunload` warning while sending/receiving, optional auto-accept toggle (off by default, skipped above 250 MB), QR origin override, and optional TURN relay settings.

---

## Security & Protocol Design

| Layer | Implementation |
| --- | --- |
| **Root key transport** | 256-bit random key encoded as base64url in `#k=` (never sent to the signaling server); `<meta name="referrer" content="no-referrer" />` prevents referrer leaks. |
| **Key print** | 4-block uppercase SHA-256 fingerprint derived from `#k=` for visual out-of-band confirmation across both devices. |
| **Epoch key derivation** | `HKDF-SHA-256` over the root key with `salt = creatorSalt \|\| joinerSalt` (64 bytes) and directional `info` labels (`cipherdrop-v2-c2j`, `cipherdrop-v2-j2c`). |
| **Key confirmation** | Encrypted `peer-hello` echoes the remote peer's 32-byte salt (`saltEcho`); mismatches abort the peer connection before any transfer or metadata exchange. |
| **Deterministic 12 B IV** | `[0]` direction (`0` creator / `1` joiner), `[1]` frame kind (`0` control / `1` data), `[2..3]` reserved, `[4..7]` `seqOrFileId` (uint32 BE), `[8..11]` `chunkIndex` (uint32 BE). |
| **16 B AAD Header** | `[0]` msgType, `[1]` flags (bit `0` = `FINAL_CHUNK`), `[2]` direction, `[3]` reserved, `[4..7]` `seqOrFileId`, `[8..11]` `chunkIndex`, `[12..15]` `totalChunks` — bound via AES-GCM `additionalData`. |
| **Replay & order checks** | Strictly monotonic `controlSeq`, duplicate `fileId` rejection, sequential `chunkIndex` enforcement, `isFinal` flag check, and exact byte-size matching. |
| **End-to-end file integrity** | Independent per-transfer `hash-wasm` `createSHA256()` digest checked on completion before closing disk streams or triggering downloads. |
| **Filename hardening** | Strips control/unsafe path/bidi characters and trailing dots/spaces, prefixes Windows reserved names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), truncates to 180 chars preserving extension, and excludes `.lnk`/`.local` picker hints. |
| **Signaling relay limits** | Text frames only, `64 KiB` max payload, `2` peers per room, `2,000` max rooms, `25` connections per IP, `45` messages per `5 s` rate limit, `25 s` ping heartbeat, vacant-role assignment, and `ALLOWED_ORIGINS` enforcement. |

---

## Tech Stack

* **Frontend:** Vanilla ES modules, HTML5, CSS3, Vite
* **Local HTTPS:** `@vitejs/plugin-basic-ssl` (dev server only; scoped via `apply: 'serve'` for production builds)
* **Pairing & Hashing:** `qr` (zero-dependency SVG QR generator), `hash-wasm` (incremental SHA-256)
* **Signaling Relay:** Node.js `http` + `ws` (WebSocket server with `/health` endpoint)
* **Browser APIs:** WebRTC (`RTCPeerConnection`, `RTCDataChannel`, `getStats()`), Web Crypto (`HKDF`, `AES-GCM`, `SHA-256`), File System Access API (`showSaveFilePicker`), Web Audio API, Screen Wake Lock API, Notifications API

---

## Project Structure

```text
cipherdrop/
├── package.json            # Frontend + local signaling scripts
├── vite.config.js          # Dev HTTPS plugin + /ws proxy to signaling server
├── index.html              # App shell, metadata, and manifest link
├── screenshots
├── server/
│   └── signaling.js        # Stateless rate-limited 2-peer WebSocket relay
└── src/
    ├── crypto.js           # HKDF handshake, nonce layout, AAD & AES-GCM framing
    ├── protocol.js         # Watermarks, sanitization, save-picker types, formatting
    ├── webrtc.js           # Signaling WS reconnect, STUN/TURN, ICE queue & restart
    ├── transfer.js         # Offer/accept flow, backpressure sender, FIFO receiver
    ├── main.js             # UI wiring, QR rendering, peer directory, alerts, HUD
    └── style.css           # Responsive indigo/slate theme & enlarged toast styles
```

---

## Local Quick Start (Laptop ↔ Phone)

### Prerequisites
* Node.js (v20+ or v22+)
* Two devices on the same Wi-Fi (or two browser tabs)

### 1. Install dependencies
```powershell
npm install
```

### 2. Start the signaling relay (Terminal 1)
```powershell
npm run signal
```
Verify health at `http://localhost:3001/health` (`{"ok":true,"rooms":0,"clients":0}`).

### 3. Start the HTTPS Vite dev server (Terminal 2)
```powershell
npm run dev
```

### 4. Pair your devices
1. Open the **`Network: https://<your-lan-ip>:5173/`** URL printed by Vite (not `localhost`, which phones cannot reach). Accept the self-signed certificate warning once.
   * *If you opened `localhost`*, paste the LAN origin into **QR Origin Override** in the left panel to regenerate a scannable QR code.
2. Scan the QR code with your phone, accept the certificate warning once, and confirm both devices show **P2P Encrypted**, `2 / 2 Peers`, and matching **Key Print** codes.
3. Drop files anywhere on the window (or press `Ctrl+V` for clipboard screenshots). Click **Save to Disk** (Chromium) or **Accept & Download** (Firefox/Safari) on the receiving device.

---

## Configuration

### Environment Variables

| Variable | Side | Default | Purpose |
| --- | --- | --- | --- |
| `VITE_SIGNAL_URL` | Frontend (build time) | `<ws/wss>://<host>/ws` | Public WebSocket URL of your deployed signaling relay (e.g. `wss://signal.example.com`). |
| `PORT` | Backend | `3001` | Port bound by `server/signaling.js` (auto-assigned on managed hosts). |
| `HOST` | Backend | `0.0.0.0` | Network interface to bind when running standalone. |
| `ALLOWED_ORIGINS` | Backend | *(empty = allow all)* | Comma-separated origin allowlist for WebSocket upgrades (e.g. `https://your-site.netlify.app`). |

### In-App Optional Controls
* **QR Origin Override:** Replaces the base URL embedded in the QR code and copied invite link when testing on LAN or behind a reverse proxy/tunnel. Leave blank on a public HTTPS deployment.
* **Cross-network TURN relay:** Defaults to `stun:stun.l.google.com:19302`. When strict corporate firewalls or symmetric NATs block direct P2P links, enter a `turn:` or `turns:` URL with username and credential and click **Save & Reconnect**.

---

## Production Deployment

Because static hosts cannot keep a persistent WebSocket process running, deploy the frontend and signaling relay separately:

### Frontend (Netlify)
1. Set `base: '/'` in `vite.config.js` and scope `basicSsl()` to dev only (`{ ...basicSsl(), apply: 'serve' }`).
2. Add `netlify.toml` (`command = "npm run build"`, `publish = "dist"`, plus an SPA `/* -> /index.html` `200` redirect).
3. Add `VITE_SIGNAL_URL` in Netlify's environment variables pointing to your live `wss://` signaling URL (trigger a redeploy whenever it changes).

### Backend (Truehost Node.js / cPanel LiteSpeed)
1. Upload `server/signaling.js`, a backend-only `package.json` (`"type": "module"` with `ws` as the only dependency), and `start.cjs`:
   ```js
   (() => import('./server/signaling.js'))();
   ```
   *(The `start.cjs` wrapper avoids `ERR_REQUIRE_ESM` when CloudLinux/LiteSpeed starts the app via CommonJS `require()`.)*
2. Configure **Setup Node.js App** in cPanel (Production mode, HTTPS subdomain, startup file `start.cjs`), run **Run NPM Install**, and restart.
3. Set `ALLOWED_ORIGINS` to your exact Netlify origin (no trailing slash).
4. Verify in browser DevTools → **Network** → **WS** that the upgrade returns `101 Switching Protocols`.

### Install as a Desktop App
With `public/manifest.webmanifest` and `public/icon.svg` linked in `index.html`, Chrome and Edge can install the hosted HTTPS site directly as a standalone app window with a desktop/taskbar icon (**Apps → Install this site as an app** in Edge, or **Cast, save, and share → Install page as app** in Chrome).

---

## Browser Support & Known Limitations

* **Direct disk streaming (`showSaveFilePicker`):** Supported in Chromium desktop browsers (Chrome/Edge). Firefox and Safari/iOS automatically fall back to `Blob` downloads and display a RAM warning for files over `250 MB`. Retained **Save Copy** blobs are capped at `64 MB` to keep tab memory bounded.
* **Symmetric NATs / strict firewalls:** STUN handles most home and office networks, but restrictive NATs require configuring a TURN relay in the app panel.
* **Trust model:** End-to-end encryption protects files and peer profiles against the signaling relay and passive network observers, assuming both devices load unmodified client code from a trusted host and compare the **Key Print** when using untrusted networks.
* **Peer limit:** Rooms are intentionally capped at `2` peers per session for direct 1-to-1 transfers and clean directional nonce separation.
* **Desktop Notifications:** Opt-in and limited to background tabs; mobile browsers that disallow non-persistent `new Notification()` calls still receive in-app toasts, the pulsing alert bar, sound chime, and vibration.