

## 2. `ARCHITECTURE.md`

```markdown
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
