# Quark Drive Lite Hub Server (`qdl-hub`)

Optional self-hosted companion server for **Quark Drive Lite**:
- Signed update manifest & changelog + direct-download packages (`/api/v1/updates/latest`, `/downloads/:file`)
- Forward-secret encrypted sanitized telemetry intake (`/api/v1/telemetry`)
- Forward-secret encrypted in-app feedback intake (`/api/v1/feedback`)
- Built-in web Admin Console (`/admin`) with aggregate statistics, feedback inbox, and release uploader

## Zero Dependencies

Runs directly on **Node.js >= 24** using built-in `node:sqlite` and `node:crypto` — no `node_modules` required.

## Security Model

- **Opt-In Strictly Enforced**: Clients send **zero** traffic unless the user explicitly enables the optional server connection.
- **Client → Server Encryption**: Ephemeral **X25519 ECDH** + **SHA-256 KDF** + **AES-256-GCM** (with AAD binding method/path/timestamp/nonce) on top of HTTPS TLS 1.2/1.3, plus ±300 s anti-replay window and nonce deduplication.
- **Server → Client Authenticity**: **Ed25519** signature over the canonical update manifest + **SHA-256** verification on every downloaded installer.
- **Privacy**: Double-layer PII scrubbing (client + server). Raw IP addresses are never written to SQLite; active counts use daily-rotated HMAC hashes.
- **Admin Console**: `scrypt` salted password hash, brute-force lockout, `HttpOnly; Secure; SameSite=Strict` HMAC session cookie, and explicit CSRF guard header.

## Server Setup (Example)

```bash
mkdir -p /opt/qdl-hub/public /opt/qdl-hub/data /opt/qdl-hub/releases
# Copy server.mjs, setup-keys.mjs, public/admin.html to /opt/qdl-hub/
node /opt/qdl-hub/setup-keys.mjs /opt/qdl-hub/.env
# Record the printed public keys (X25519 & Ed25519) for the client build and keep .env chmod 600 (NEVER commit .env!)
node /opt/qdl-hub/server.mjs
```
