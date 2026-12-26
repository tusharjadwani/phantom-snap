# AGENTS.md — PhantomSnap Security Constitution & Coding Rules

You are an autonomous coding agent working on **PhantomSnap**, a zero-knowledge, end-to-end encrypted (E2EE), ephemeral browser messaging and snap platform. **Security is non-negotiable.** Never trade security for convenience or a quick build fix.

Always read `ARCHITECTURE.md` before planning or modifying code.

---

## 1. Hard Security Bans (Automatic PR Rejection)

Never introduce any of the following anywhere in this repository:

1. **Zero Insecure Browser Storage:**
   - NEVER use `localStorage` or `sessionStorage` for keys, tokens, session IDs, user metadata, or decrypted content.
   - Authentication sessions MUST use `HttpOnly; Secure; SameSite=Strict` cookies set by the Rust API.
   - Encrypted cryptographic state MUST live exclusively in IndexedDB, sealed with a non-extractable Web Crypto wrapping key (`extractable: false`).
2. **Zero XSS Sinks:**
   - NEVER use `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `document.write`, `eval(`, or `new Function(`.
   - All DOM updates must comply with `require-trusted-types-for 'script'`.
3. **Zero Third-Party Scripts or External CDNs:**
   - NEVER load JavaScript, CSS, fonts, WASM, or ML models from external CDNs (`unpkg`, `jsdelivr`, `cdnjs`, Google Fonts, analytics, ads).
   - Every asset (including MediaPipe WASM and `.task` models) MUST be bundled or self-hosted under `apps/web/public/`.
4. **Zero CSP Weakening:**
   - NEVER add `'unsafe-inline'`, `'unsafe-eval'`, or wildcard `*` origins to `apps/web/public/_headers`.
   - Keep `script-src 'self' 'wasm-unsafe-eval'`, `require-trusted-types-for 'script'`, `Cross-Origin-Opener-Policy: same-origin`, and `Cross-Origin-Embedder-Policy: require-corp` intact at all times.
5. **Zero Custom Cryptography:**
   - NEVER invent custom encryption schemes, hand-rolled key exchanges, or "temporary" JS crypto wrappers.
   - Use ONLY audited crates inside `crates/crypto-wasm`: `openmls` (with `js` feature for `wasm32-unknown-unknown`), `openmls_rust_crypto` (or `libcrux-provider`), `aes-gcm`, `sha2`, `hmac`, `argon2`, `hkdf`, and `zeroize`.
6. **Strict Crypto Worker Isolation:**
   - NEVER import `wasm-pkg` or touch raw private keys, MLS state, or plaintext media decryption keys on the main React UI thread.
   - All WASM cryptography MUST execute inside `apps/web/src/workers/crypto.worker.ts` (and `apps/web/src/workers/sframe.worker.ts` for WebRTC frames).
   - Overwrite sensitive plaintext/key `Uint8Array` buffers with `.fill(0)` (JS) and `Zeroize` (Rust) immediately after use.
7. **Server-Side Enforcement Only:**
   - NEVER rely on React UI checks alone for authorization, friend checks, snap expiration, single-view enforcement, or upload size limits (strict 5 MB cap for free tier). Every rule MUST be enforced in `services/api`.
   - NEVER log plaintext tokens, cookies, pre-signed URLs, IP-to-recipient mappings, or request bodies in backend logs.
8. **Zero Test Tampering:**
   - NEVER delete, skip (`#[ignore]`, `.skip`), or mock out real cryptographic, database, or security assertions just to make CI pass.

---

## 2. Engineering & Stack Standards

- **Backend (`services/api`):** Rust stable, **Axum 0.8** (MUST use `/{param}` route syntax, NOT `/:param`), `tokio`, `sqlx` (compile-time checked or parameterized queries only — zero string-concatenated SQL), `webauthn-rs`, `tower_governor` for rate limiting.
- **MLS Commit Ordering:** Every MLS group commit MUST be atomically serialized in PostgreSQL (`UPDATE mls_groups SET epoch = epoch + 1 WHERE id = $1 AND epoch = $2`). Stale epochs MUST return HTTP `409 Conflict`.
- **Metadata Padding:** Pad all MLS ciphertext envelopes to fixed 512-byte bucket increments before transmission.
- **Crypto WASM (`crates/crypto-wasm`):** Compiles cleanly to `wasm32-unknown-unknown` via `wasm-pack build --target web --release`.
- **Frontend (`apps/web`):** React + TypeScript (`strict: true`) + Vite + `pnpm`. Minimal dependency tree. Ephemeral snaps render exclusively onto `<canvas>` — never persistent `<img>` or `<video>` tags backed by long-lived object URLs.
- **Ephemeral Media:** Strip all EXIF/device metadata locally by re-encoding photos to WebP (<= 250 KB target) and videos via WebCodecs (<= 2 MB target for 10s) before transferring buffers to `crypto.worker.ts`.

---

## 3. Mandatory Pre-Push Workflow

Before pushing a branch or opening a Pull Request:

1. Limit edits strictly to the files and scope specified in the current ticket. Do not refactor unrelated modules or add unapproved packages.
2. Write or update real unit and integration tests covering both the happy path and security failure cases (e.g., unauthorized access, wrong epoch, tampered ciphertext/SHA-256 mismatch, expired blob).
3. Run the full repository security gate inside your cloud terminal:
   ```bash
   bash scripts/security-check.sh
