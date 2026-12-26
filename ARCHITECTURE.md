# ARCHITECTURE.md — PhantomSnap Technical Specification

PhantomSnap is a zero-knowledge, end-to-end encrypted, self-destructing snap and messaging web application. The server is treated as an untrusted blind router and temporary ciphertext store; all cryptography, camera processing, EXIF stripping, and AR rendering execute locally on the client device.

---

## 1. Monorepo Layout

```text
phantom-snap/
├── AGENTS.md                        # Mandatory AI coding & security rules
├── ARCHITECTURE.md                  # Single source of truth (this file)
├── docker-compose.yml               # Local PostgreSQL 16 + MinIO (S3-compatible) for dev
├── scripts/
│   └── security-check.sh            # Unified local + CI security & build gate
├── .github/workflows/
│   └── security-gate.yml            # GitHub Actions PR blocker
├── crates/
│   ├── crypto-wasm/                 # Rust -> WASM (OpenMLS + AES-256-GCM + SHA-256 + Zeroize)
│   └── shared-proto/                # Shared Rust wire types (WebSocket & REST contracts)
├── services/
│   └── api/                         # Rust Axum 0.8 backend (deployed on Render / Oracle Free)
│       ├── Dockerfile               # Multi-stage static/minimal Linux container
│       ├── migrations/              # SQLx PostgreSQL migrations (deployed on Neon)
│       └── src/
│           ├── main.rs              # Router, middleware, CORS, rate limits
│           ├── auth/                # webauthn-rs passkeys + HttpOnly sessions
│           ├── friends/             # Mutual friend graph & blocking
│           ├── mls_ds/              # MLS Delivery Service (epoch locking & KeyPackages)
│           ├── ws/                  # In-memory WebSocket hub (DashMap, zero disk queues)
│           ├── storage/             # Backblaze B2 / S3 pre-signed URLs + immediate purge
│           ├── calls/               # MLS-wrapped WebRTC signaling + TURN credentials
│           ├── push/                # Payload-less VAPID Web Push wake-ups
│           └── transparency/        # Append-only Key Transparency Merkle tree & franking
└── apps/
    └── web/                         # React + TypeScript + Vite (deployed on Cloudflare Pages)
        ├── public/
        │   ├── _headers             # Strict CSP, Trusted Types, COOP, COEP, HSTS
        │   ├── sw.js                # Zero-knowledge Web Push Service Worker
        │   └── mediapipe/           # Self-hosted Face Landmarker WASM & .task model
        └── src/
            ├── wasm-pkg/            # Generated wasm-pack output (imported ONLY by workers)
            ├── workers/
            │   ├── crypto.worker.ts # Owns OpenMLS state, IndexedDB vault, AES-GCM blobs
            │   └── sframe.worker.ts # WebRTC RTCRtpScriptTransform frame encryption
            ├── lib/
            │   ├── workerRpc.ts     # Typed postMessage bridge to crypto.worker.ts
            │   └── api.ts           # Cookie-authenticated fetch wrapper
            └── features/
                ├── auth/            # WebAuthn PRF passkeys + Argon2id PIN fallback
                ├── friends/         # Search, requests, blocking
                ├── chat/            # E2EE 1:1 & group chat + Safety Number QR modal
                ├── camera/          # getUserMedia, WebCodecs, EXIF strip, AR lenses
                ├── snaps/           # Hold-to-view Canvas, watermark, blur/screenshot alerts
                ├── stories/         # 24-hour friend-group encrypted Stories
                └── calls/           # 1:1 P2P WebRTC + SFrame audio/video calls
```

---

## 2. Deployment & $0 Infrastructure Map

| Layer | Provider | Security & Cost Invariants |
| :--- | :--- | :--- |
| Frontend + WASM | Cloudflare Pages | `_headers` enforces strict CSP + cross-origin isolation; zero third-party scripts. |
| API & WebSockets | Render Free (Docker) | Stateless Axum 0.8 binary; transient WS queues stay in RAM (`DashMap`), never written to disk. |
| Relational DB | Neon PostgreSQL | Stores accounts, public keys, MLS KeyPackages, opaque ciphertexts, and blob pointers only. |
| Encrypted Blobs | Backblaze B2 (Private) | Server-generated single-use pre-signed PUT/GET URLs; 1-day bucket lifecycle auto-purge + API `DeleteObject` on view. |
| Live Calls | Cloudflare STUN + Metered TURN | 1:1 P2P first; TURN fallback only on symmetric NAT; all media frames encrypted end-to-end via SFrame. |

---

## 3. PostgreSQL Schema Contract (`services/api/migrations/`)

All primary keys use UUIDv7 or UUIDv4 unless sequential ordering is required.

- `users`: `id UUID PK`, `username CITEXT UNIQUE NOT NULL`, `tier TEXT NOT NULL DEFAULT 'free'`, `created_at TIMESTAMPTZ`
- `passkey_credentials`: `credential_id BYTEA PK`, `user_id UUID FK -> users`, `passkey_json JSONB NOT NULL`, `created_at TIMESTAMPTZ`
- `sessions`: `token_hash BYTEA PK` (SHA-256 of cookie value, never raw token), `user_id UUID FK`, `device_id UUID NULL`, `expires_at TIMESTAMPTZ NOT NULL`
- `devices`: `id UUID PK`, `user_id UUID FK`, `identity_pub_key BYTEA NOT NULL`, `signature_pub_key BYTEA NOT NULL`, `revoked_at TIMESTAMPTZ NULL`, `created_at TIMESTAMPTZ`
- `key_packages`: `id UUID PK`, `device_id UUID FK`, `mls_key_package BYTEA NOT NULL`, `consumed BOOLEAN NOT NULL DEFAULT FALSE`, `created_at TIMESTAMPTZ`
- `friendships`: `requester_id UUID FK`, `addressee_id UUID FK`, `status TEXT CHECK (status IN ('pending','accepted','blocked'))`, `updated_at TIMESTAMPTZ`, `PRIMARY KEY (requester_id, addressee_id)`
- `mls_groups`: `id UUID PK`, `group_type TEXT CHECK (group_type IN ('dm','group','story'))`, `epoch BIGINT NOT NULL DEFAULT 0`, `created_by UUID FK`, `created_at TIMESTAMPTZ`
- `mls_group_members`: `group_id UUID FK`, `user_id UUID FK`, `joined_at TIMESTAMPTZ`, `PRIMARY KEY (group_id, user_id)`
- `mls_messages`: `id BIGSERIAL PK`, `group_id UUID FK`, `epoch BIGINT NOT NULL`, `msg_type TEXT CHECK (msg_type IN ('commit','welcome','application'))`, `ciphertext BYTEA NOT NULL`, `created_at TIMESTAMPTZ`, `expires_at TIMESTAMPTZ NOT NULL`
- `snap_blobs`: `blob_id UUID PK`, `sender_id UUID FK`, `recipient_id UUID FK`, `object_key TEXT UNIQUE NOT NULL`, `size_bytes INT NOT NULL`, `viewed_at TIMESTAMPTZ NULL`, `expires_at TIMESTAMPTZ NOT NULL`
- `push_subscriptions`: `id UUID PK`, `user_id UUID FK`, `device_id UUID FK`, `endpoint TEXT NOT NULL`, `p256dh BYTEA NOT NULL`, `auth BYTEA NOT NULL`
- `key_transparency_log`: `seq BIGSERIAL PK`, `user_id UUID FK`, `device_id UUID FK`, `key_hash BYTEA NOT NULL`, `prev_root BYTEA NOT NULL`, `new_root BYTEA NOT NULL`, `created_at TIMESTAMPTZ`
- `abuse_reports`: `id UUID PK`, `reporter_id UUID FK`, `reported_user_id UUID FK`, `franking_tag BYTEA NOT NULL`, `evidence_blob_key TEXT NOT NULL`, `created_at TIMESTAMPTZ`

---

## 4. Cryptographic & Vault Contracts

### 4.1 Browser Key Custody (`crypto.worker.ts`)
1. During WebAuthn login/registration, request the `prf` extension with a fixed domain-separated salt (`"phantom-snap-vault-v1"`).
2. Feed the 32-byte PRF output through Web Crypto `HKDF-SHA256` to derive an AES-256-GCM wrapping key with **`extractable: false`**.
3. Persist the non-extractable `CryptoKey` handle in IndexedDB (`vault_meta` store).
4. **Fallback:** If the platform authenticator does not return PRF output, prompt for a local Vault PIN/Passphrase and derive the 32-byte input key via **Argon2id** inside `crates/crypto-wasm`, then import as a non-extractable AES-256-GCM wrapping key.
5. Every OpenMLS state snapshot saved to IndexedDB (`vault_state` store) is encrypted under this wrapping key with a fresh 96-bit IV.

### 4.2 Worker RPC Boundary (`apps/web/src/lib/workerRpc.ts`)
The UI thread communicates with `crypto.worker.ts` exclusively via structured messages (never raw private keys):
- `unlockVault({ prfBytes? | pin? }) -> { unlocked: boolean, deviceId: string }`
- `lockVault() -> void` (zeroizes all WASM memory)
- `generateKeyPackages({ count }) -> { packages: Uint8Array[] }`
- `createGroup({ groupId, peerKeyPackages }) -> { welcomeBytes, commitBytes }`
- `joinGroup({ welcomeBytes }) -> { groupId, epoch }`
- `encryptAppMessage({ groupId, payloadJson }) -> { paddedCiphertext: Uint8Array }`
- `decryptMessage({ groupId, paddedCiphertext }) -> { payloadJson, senderDeviceId, epoch }`
- `getSafetyNumber({ groupId }) -> { digits60: string, qrPayload: string }`
- `encryptMediaBlob({ mediaBuffer /* Transferable */ }) -> { ciphertext: ArrayBuffer, keyB64, ivB64, sha256Hex, frankingTagHex }`
- `decryptMediaBlob({ ciphertext /* Transferable */, keyB64, ivB64, expectedSha256Hex }) -> { plaintext: ArrayBuffer }`
- `exportSFrameKey({ groupId, callId }) -> { keyMaterial /* transferred only to sframe.worker.ts */ }`

---

## 5. Ephemeral Snap Lifecycle

1. **Capture & Strip:** `getUserMedia()` -> Canvas/WebGL AR lens -> WebP (photo <= 250 KB) or WebCodecs (10s video <= 2 MB) stripping all EXIF metadata.
2. **Zero-Copy Encrypt:** Transfer `ArrayBuffer` to `crypto.worker.ts` -> one-time AES-256-GCM key + 96-bit IV + SHA-256 + HMAC franking tag -> zeroize plaintext buffer.
3. **Blind Upload:** `POST /api/v1/snaps/upload-url` validates friendship and size (<= 5 MB), returns single-use B2 `PUT` URL -> browser uploads ciphertext directly to B2.
4. **Encrypted Pointer:** Client sends `{ type: "snap", blobId, keyB64, ivB64, sha256Hex, frankingTagHex, mime, timerSec }` inside the padded MLS application message over `/ws`.
5. **Hold-to-View Render:** Recipient holds pointer down -> requests single-use B2 `GET` URL (`POST /api/v1/snaps/{blob_id}/download-url`) -> worker verifies SHA-256 and decrypts -> renders frames directly to `<canvas>` with subtle diagonal forensic watermark (`@viewer · UTC`). Blanks instantly and sends encrypted alert on `visibilitychange`, `blur`, or `PrintScreen`.
6. **Shred & Purge:** On release or timer expiry -> zeroize decrypted buffers (`.fill(0)`), clear canvas, drop key -> call `POST /api/v1/snaps/{blob_id}/viewed` -> Rust API immediately executes B2 `DeleteObject` and marks `viewed_at` so no second download URL is ever issued.

---

## 6. REST & WebSocket API Conventions

- Base prefix: `/api/v1` (all routes use Axum 0.8 `/{param}` syntax).
- WebSocket endpoint: `/ws` (authenticated via `HttpOnly` session cookie + `Origin` header check against `ALLOWED_ORIGIN`).
- Health endpoint: `GET /healthz` -> `200 OK` (used by Render health checks).
- Rate limiting: Strict per-IP and per-user limits via `tower_governor` on `/api/v1/auth/*`, `/api/v1/snaps/upload-url`, and `/ws`.
