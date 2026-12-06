# ControlSup Signaling Server: How It Works

This repo is only the **signaling server** for ControlSup, a remote-desktop app in the style of AnyDesk or TeamViewer. It contains no frontend code.

The server helps two devices find each other and agree to connect. After that they talk directly over WebRTC, so no video or input passes through this server.

```
Device B (visitor) ──ws──┐                  ┌──ws── Device A (host)
                         ├── this server ───┤
                         │  auth, pairing,  │
                         │  relays offer/   │
                         │  answer/ICE      │
                         └──────────────────┘
B ◄════════ WebRTC direct (or through a TURN server) ════════► A
```

## Files

| File | What it does |
|---|---|
| [main.go](main.go) | Reads the env vars, opens the SQLite database, and serves two routes: `GET /health` and `GET /ws`. Uses TLS if a cert is set. |
| [auth.go](auth.go) | Login with no passwords. Each device has an ed25519 keypair, and its **device ID = sha256(public key)**, first 16 bytes in hex. |
| [store.go](store.go) | SQLite with two tables. `secrets` holds each device's unattended-access password, hashed with argon2. `trusted` holds which devices A has trusted and with what permissions. |
| [hub.go](hub.go) | Everything else, kept in memory behind one mutex: connected clients, one-time codes, pending requests and active sessions. |
| [server_test.go](server_test.go) | End-to-end tests that run against `httptest`. |

## Auth handshake ([auth.go](auth.go))

1. Client sends `hello{pubkey}` (base64 ed25519 public key).
2. Server replies `challenge{nonce}` (32 random bytes, base64).
3. Client sends `auth{sig}`, a signature over `"controlsup-auth-v1:" + nonce`.
4. Server replies `authed{deviceId}`.

The handshake must finish within 10 seconds or the socket is closed.

## Connection flow ([hub.go](hub.go))

1. **A** sends `new_code` and gets a 9-digit code that lasts 10 minutes and works once. A reads it out to B.
2. **B** sends `connect{to: A_id, code}`. One IP may send 5 wrong codes per 10 minutes; after that it gets `rejected{reason: rate_limited}`. After 20 wrong guesses in total (from any IP) the code is replaced with a new one.
3. **A** gets `incoming{requestId, from, needsConsent:true}` and shows an "Allow?" prompt.
4. **A** sends `consent{requestId, accept, trust, perms}`.
   - Allowed perms: `view, voice, control, clipboard, files_send, files_receive, terminal`.
   - `trust: true` saves B and its perms so A is not asked again.
5. Both sides get `session{sessionId, peer, initiator, perms, iceServers}`. **B** is the initiator and creates the WebRTC offer.
6. Both send `signal{sessionId, data}` to pass SDP and ICE to each other through the server.
7. Either side sends `end{sessionId}`, or simply disconnecting ends the session. Both get `ended`.

### Unattended access (trusted devices)

- A sets a password with `set_secret{secret}` (8 characters minimum) and gets back `secret_set`.
- If A trusted B earlier, B can send `connect{to, secret}`. The session starts with no prompt, using the permissions A saved.
- After 5 wrong secrets from B, A's trust in B is removed automatically and A gets `untrusted{deviceId, reason}`.
- A can list the devices it trusts with `list_trusted` and gets `trusted{devices: [{deviceId, perms}]}`.
- A can remove trust itself with `untrust{deviceId}`, which also ends any open session with that device.

### Message reference

**Client → server:** `hello, auth, new_code, set_secret, connect, consent, signal, end, untrust, list_trusted`

**Server → client:** `challenge, authed, code, incoming, cancelled, rejected, session, signal, ended, untrusted, trusted, secret_set, error`

`rejected.reason` is one of `unavailable`, `denied` (wrong code or secret, which get the same reply on purpose), `declined`, or `rate_limited`.

### Limits

- 20 open sockets per IP (more get HTTP 429).
- 200 messages per socket per 10 seconds (more close the socket).
- 5 wrong codes per IP per 10 minutes.
- At most 4 argon2 hashes at once (64 MB each).
- HTTP header timeout 10 s, idle timeout 120 s.

## What a frontend has to do

The Flutter client lives in `../control_sup_frontend` (Android = host phone, web = helper). Any client must:

- Create an ed25519 keypair on first launch and keep it in the OS keychain. That keypair **is** the device's identity.
- Open `wss://host/ws` and run the hello → challenge → auth handshake.
- **Host side (A):** show the device ID and the code, show the Allow prompt with permission checkboxes and a "trust" option, and **enforce the granted permissions itself**. The server only passes them along.
- **Visitor side (B):** have a field for the ID and the code or secret. When the session starts, create an `RTCPeerConnection` with the `iceServers` received, make the offer, and exchange messages through `signal`.
- **Media:** screen capture as a video track, and a data channel for mouse/keyboard input, clipboard, files and terminal. Injecting input into the OS needs native code, such as Rust in Tauri or nut.js in Electron.

## Environment variables

See [.env.example](.env.example).

| Var | Required? | What it is |
|---|---|---|
| `ADDR` | no, defaults to `:8080` | Address and port to listen on |
| `DB_PATH` | no, defaults to `controlsup.db` | The SQLite file |
| `TLS_CERT` / `TLS_KEY` | only if no proxy handles TLS | Cert and key paths. Leave empty for local development, or if Caddy or nginx sits in front. |
| `ICE_URLS` | **yes for real use** | STUN/TURN URLs, comma-separated |
| `TURN_SECRET` | if you use TURN | Must match `static-auth-secret` in the **coturn** config, which also needs `use-auth-secret` |
| `TRUST_PROXY` | only behind your own proxy | `true` makes the limits use the client IP from `X-Forwarded-For`. Leave it off without a proxy, or clients could fake their IP. |
| `WEB_DIR` | to use the web app | Folder with the Flutter web build (`../control_sup_frontend/build/web`). Served at `/`, on the same origin as `/ws`, because the websocket library rejects browsers from other origins. |

### Running locally

Needs Go 1.27.2 or newer (see [go.mod](go.mod)). Nothing else is required for local development.

```sh
cp .env.example .env
set -a; . ./.env; set +a; go run .
go test ./...
```

### Production

- A **coturn** server on a public IP. Without TURN, about 10–20% of connections fail behind strict NATs.
- A domain with TLS, either through `TLS_CERT`/`TLS_KEY` or a proxy like Caddy.

## Roadmap

1. **Done:** auth, pairing codes, consent, trusted devices (list and revoke), relaying of signaling messages, TURN credentials, TLS, rate limits.
2. **Next for the backend:**
   - Dockerfile
   - Refreshing TURN credentials during a session (they expire after 24h)
3. **Frontend MVP:** a Tauri/Electron app with the keypair, handshake and code flow, view-only screen sharing over WebRTC, and the visitor's ID/code UI.
4. **Remote control:** an input data channel, OS input injection, and enforcing the permissions on A's side.
5. **Extras:** clipboard, file transfer, terminal and voice, each tied to its permission.
6. **Deploy:** the server behind Caddy for TLS, coturn on a public IP, and code signing for the desktop builds.
7. **Scaling, only if needed:** state lives in memory on one instance today. Moving it to Redis would let you run more than one server.

## Known limits

- All live state is in memory, so a restart drops sessions, codes, and wrong-secret counts.
- One global mutex and one SQLite connection: fine for a single instance.
- TURN credentials last 24h, so a call longer than that can lose its relay.
