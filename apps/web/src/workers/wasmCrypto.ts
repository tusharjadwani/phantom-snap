import init, {
  crypto_wasm_version,
  decrypt_media_blob_wasm,
  derive_vault_key_argon2id,
  encrypt_media_blob_wasm,
  MlsClient,
} from "../wasm-pkg/crypto_wasm.js";
import wasmUrl from "../wasm-pkg/crypto_wasm_bg.wasm?url";

export interface DevicePublicKeys {
  identityPubKey: Uint8Array<ArrayBuffer>;
  signaturePubKey: Uint8Array<ArrayBuffer>;
}

export interface EncryptedMediaResult {
  ciphertext: Uint8Array<ArrayBuffer>;
  key: Uint8Array<ArrayBuffer>;
  iv: Uint8Array<ArrayBuffer>;
  sha256: Uint8Array<ArrayBuffer>;
}

let wasmInitPromise: Promise<void> | null = null;

function validateSameOriginWasmUrl(rawUrl: string): string {
  if (typeof rawUrl !== "string" || rawUrl.trim().length === 0) {
    throw new TypeError("WASM asset URL must be a non-empty string");
  }

  const baseOrigin =
    typeof self !== "undefined" && self.location?.origin
      ? self.location.origin
      : "http://localhost";
  const parsed = new URL(rawUrl, baseOrigin);

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new TypeError(
      `Blocked WASM asset URL with disallowed protocol: ${parsed.protocol}`,
    );
  }

  if (
    typeof self !== "undefined" &&
    self.location?.origin &&
    parsed.origin !== self.location.origin
  ) {
    throw new TypeError(`Blocked cross-origin WASM asset URL: ${parsed.origin}`);
  }

  return parsed.href;
}

function toStandaloneBytes(source: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(new ArrayBuffer(source.byteLength));
  copy.set(source);
  return copy;
}

/**
 * Lazily initializes the self-hosted OpenMLS + AEAD + Argon2id WASM module.
 * Must only be called from inside a dedicated Web Worker.
 */
export async function ensureWasmInitialized(): Promise<void> {
  if (!wasmInitPromise) {
    const safeUrl = validateSameOriginWasmUrl(wasmUrl);
    wasmInitPromise = init({ module_or_path: safeUrl })
      .then(() => undefined)
      .catch((error: unknown) => {
        wasmInitPromise = null;
        throw error;
      });
  }
  await wasmInitPromise;
}

export async function getCryptoWasmVersion(): Promise<string> {
  await ensureWasmInitialized();
  return crypto_wasm_version();
}

export async function deriveVaultKeyArgon2idWasm(
  password: Uint8Array,
  salt: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  await ensureWasmInitialized();
  const derived = derive_vault_key_argon2id(password, salt);
  try {
    return toStandaloneBytes(derived);
  } finally {
    derived.fill(0);
  }
}

export async function createMlsIdentity(
  userId: string,
  deviceId: string,
): Promise<MlsClient> {
  await ensureWasmInitialized();
  return MlsClient.create_identity(userId, deviceId);
}

export async function importMlsSnapshot(
  snapshot: Uint8Array,
): Promise<MlsClient> {
  await ensureWasmInitialized();
  return MlsClient.import_snapshot(snapshot);
}

export function readMlsPublicKeys(client: MlsClient): DevicePublicKeys {
  return {
    identityPubKey: toStandaloneBytes(client.identity_pub_key()),
    signaturePubKey: toStandaloneBytes(client.signature_pub_key()),
  };
}

export async function encryptMediaBlobWasm(
  plaintext: Uint8Array,
  aad: Uint8Array,
): Promise<EncryptedMediaResult> {
  await ensureWasmInitialized();
  const handle = encrypt_media_blob_wasm(plaintext, aad);
  try {
    const rawCiphertext = handle.ciphertext;
    const rawKey = handle.key;
    const rawIv = handle.iv;
    const rawSha256 = handle.sha256;
    try {
      return {
        ciphertext: toStandaloneBytes(rawCiphertext),
        key: toStandaloneBytes(rawKey),
        iv: toStandaloneBytes(rawIv),
        sha256: toStandaloneBytes(rawSha256),
      };
    } finally {
      rawKey.fill(0);
    }
  } finally {
    handle.free();
  }
}

export async function decryptMediaBlobWasm(
  ciphertext: Uint8Array,
  key: Uint8Array,
  iv: Uint8Array,
  expectedSha256: Uint8Array,
  aad: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  await ensureWasmInitialized();
  const rawPlaintext = decrypt_media_blob_wasm(
    ciphertext,
    key,
    iv,
    expectedSha256,
    aad,
  );
  try {
    return toStandaloneBytes(rawPlaintext);
  } finally {
    rawPlaintext.fill(0);
  }
}

export type { MlsClient };
