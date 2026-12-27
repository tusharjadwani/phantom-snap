export type VaultKdf =
  | "webauthn-prf"
  | "pin-argon2id-wasm"
  | "pin-pbkdf2-sha256";

export type Argon2idKdfAdapter = (
  password: Uint8Array,
  salt: Uint8Array,
) => Promise<Uint8Array>;

export interface VaultEngineOptions {
  deriveArgon2idKey?: Argon2idKdfAdapter;
}

export interface VaultMetaRecord {
  userId: string;
  kdf: VaultKdf;
  salt: Uint8Array<ArrayBuffer>;
  iterations?: number;
  createdAt: string;
}

export interface VaultStateRecord {
  version: 1;
  iv: Uint8Array<ArrayBuffer>;
  ciphertext: Uint8Array<ArrayBuffer>;
}

export interface VaultStore {
  getMeta: (userId: string) => Promise<VaultMetaRecord | undefined>;
  putMeta: (record: VaultMetaRecord) => Promise<void>;
  getState: (stateKey: string) => Promise<VaultStateRecord | undefined>;
  putState: (stateKey: string, record: VaultStateRecord) => Promise<void>;
}

export interface VaultStatusResult {
  initialized: boolean;
  unlocked: boolean;
  kdf: VaultKdf | null;
  deviceId: string | null;
}

export interface UnlockVaultInput {
  userId: string;
  prfBytes?: Uint8Array;
  pin?: string;
}

export interface UnlockVaultResult {
  unlocked: true;
  deviceId: string;
  kdf: VaultKdf;
}

interface CanaryPayload {
  magic: typeof VAULT_CANARY_MAGIC;
  userId: string;
  deviceId: string;
  createdAt: string;
}

const DB_NAME = "phantom_snap_vault";
const DB_VERSION = 1;
const STORE_META = "vault_meta";
const STORE_STATE = "vault_state";

const PRF_KEY_BYTES = 32;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const MIN_PIN_LENGTH = 8;
const PIN_PBKDF2_ITERATIONS = 600_000;
const HKDF_INFO = "phantom-snap-vault-wrap-v1";
const VAULT_CANARY_MAGIC = "vault-canary-v1";

function toStandaloneBytes(source: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(new ArrayBuffer(source.byteLength));
  copy.set(source);
  return copy;
}

function getCrypto(): Crypto {
  if (!globalThis.crypto || !globalThis.crypto.subtle) {
    throw new Error("Web Crypto API is unavailable in this environment");
  }
  return globalThis.crypto;
}

function canaryStateKey(userId: string): string {
  return `${userId}:canary`;
}

function buildAad(userId: string, kdf: VaultKdf, recordKey: string): Uint8Array<ArrayBuffer> {
  const encoded = new TextEncoder().encode(`${userId}:${kdf}:${recordKey}`);
  return toStandaloneBytes(encoded);
}

async function derivePrfWrappingKey(
  prfBytes: Uint8Array,
  salt: Uint8Array<ArrayBuffer>,
): Promise<CryptoKey> {
  if (prfBytes.byteLength !== PRF_KEY_BYTES) {
    prfBytes.fill(0);
    throw new Error(`Expected ${PRF_KEY_BYTES}-byte WebAuthn PRF output`);
  }

  const cryptoApi = getCrypto();
  const keyInput = toStandaloneBytes(prfBytes);
  // Zeroize caller-owned raw PRF bytes immediately after copying into HKDF import buffer.
  prfBytes.fill(0);

  try {
    const baseKey = await cryptoApi.subtle.importKey(
      "raw",
      keyInput,
      "HKDF",
      false,
      ["deriveKey"],
    );

    const info = toStandaloneBytes(new TextEncoder().encode(HKDF_INFO));
    return await cryptoApi.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt,
        info,
      },
      baseKey,
      {
        name: "AES-GCM",
        length: 256,
      },
      false,
      ["encrypt", "decrypt"],
    );
  } finally {
    keyInput.fill(0);
  }
}

async function derivePinWrappingKey(
  pin: string,
  salt: Uint8Array<ArrayBuffer>,
  iterations: number,
): Promise<CryptoKey> {
  if (pin.length < MIN_PIN_LENGTH) {
    throw new Error(`Local Vault PIN must be at least ${MIN_PIN_LENGTH} characters`);
  }

  const cryptoApi = getCrypto();
  const pinBytes = toStandaloneBytes(new TextEncoder().encode(pin));

  try {
    const baseKey = await cryptoApi.subtle.importKey(
      "raw",
      pinBytes,
      "PBKDF2",
      false,
      ["deriveKey"],
    );

    return await cryptoApi.subtle.deriveKey(
      {
        name: "PBKDF2",
        hash: "SHA-256",
        salt,
        iterations,
      },
      baseKey,
      {
        name: "AES-GCM",
        length: 256,
      },
      false,
      ["encrypt", "decrypt"],
    );
  } finally {
    pinBytes.fill(0);
  }
}

async function derivePinArgon2idWrappingKey(
  pin: string,
  salt: Uint8Array<ArrayBuffer>,
  deriveArgon2idKey: Argon2idKdfAdapter,
): Promise<CryptoKey> {
  if (pin.length < MIN_PIN_LENGTH) {
    throw new Error(`Local Vault PIN must be at least ${MIN_PIN_LENGTH} characters`);
  }

  const cryptoApi = getCrypto();
  const pinBytes = toStandaloneBytes(new TextEncoder().encode(pin));
  let rawDerived: Uint8Array | null = null;
  let keyCopy: Uint8Array<ArrayBuffer> | null = null;

  try {
    rawDerived = await deriveArgon2idKey(pinBytes, salt);
    if (rawDerived.byteLength !== PRF_KEY_BYTES) {
      throw new Error(
        `Expected ${PRF_KEY_BYTES}-byte Argon2id derived key, got ${rawDerived.byteLength}`,
      );
    }

    keyCopy = toStandaloneBytes(rawDerived);
    return await cryptoApi.subtle.importKey(
      "raw",
      keyCopy,
      {
        name: "AES-GCM",
        length: 256,
      },
      false,
      ["encrypt", "decrypt"],
    );
  } finally {
    pinBytes.fill(0);
    rawDerived?.fill(0);
    keyCopy?.fill(0);
  }
}

async function encryptRecord(
  wrappingKey: CryptoKey,
  plaintext: Uint8Array,
  aad: Uint8Array<ArrayBuffer>,
): Promise<VaultStateRecord> {
  const cryptoApi = getCrypto();
  const iv = new Uint8Array(new ArrayBuffer(IV_BYTES));
  cryptoApi.getRandomValues(iv);

  const plaintextCopy = toStandaloneBytes(plaintext);
  try {
    const ciphertextBuf = await cryptoApi.subtle.encrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData: aad,
      },
      wrappingKey,
      plaintextCopy,
    );

    return {
      version: 1,
      iv,
      ciphertext: new Uint8Array(ciphertextBuf),
    };
  } finally {
    plaintextCopy.fill(0);
  }
}

async function decryptRecord(
  wrappingKey: CryptoKey,
  record: VaultStateRecord,
  aad: Uint8Array<ArrayBuffer>,
): Promise<Uint8Array<ArrayBuffer>> {
  const cryptoApi = getCrypto();
  const iv = toStandaloneBytes(record.iv);
  const ciphertext = toStandaloneBytes(record.ciphertext);

  const plaintextBuf = await cryptoApi.subtle.decrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: aad,
    },
    wrappingKey,
    ciphertext,
  );

  return new Uint8Array(plaintextBuf);
}

function openVaultDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);

    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(STORE_META)) {
        db.createObjectStore(STORE_META, { keyPath: "userId" });
      }
      if (!db.objectStoreNames.contains(STORE_STATE)) {
        db.createObjectStore(STORE_STATE);
      }
    };

    request.onsuccess = () => resolve(request.result);
    request.onerror = () =>
      reject(request.error ?? new Error("Failed to open IndexedDB vault"));
  });
}

function idbRequestToPromise<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () =>
      reject(request.error ?? new Error("IndexedDB request failed"));
  });
}

function putAndWaitForCommit(
  tx: IDBTransaction,
  invoke: () => IDBRequest<IDBValidKey>,
): Promise<void> {
  return new Promise((resolve, reject) => {
    let requestError: DOMException | null = null;
    tx.oncomplete = () => resolve();
    tx.onerror = () =>
      reject(
        tx.error ?? requestError ?? new Error("IndexedDB transaction failed"),
      );
    tx.onabort = () =>
      reject(
        tx.error ?? requestError ?? new Error("IndexedDB transaction aborted"),
      );

    const request = invoke();
    request.onerror = () => {
      requestError = request.error;
    };
  });
}

export function createIndexedDbVaultStore(): VaultStore {
  let dbPromise: Promise<IDBDatabase> | null = null;

  const getDb = () => {
    if (!dbPromise) {
      dbPromise = openVaultDatabase();
    }
    return dbPromise;
  };

  return {
    async getMeta(userId: string): Promise<VaultMetaRecord | undefined> {
      const db = await getDb();
      const tx = db.transaction(STORE_META, "readonly");
      const store = tx.objectStore(STORE_META);
      return idbRequestToPromise<VaultMetaRecord | undefined>(
        store.get(userId),
      );
    },
    async putMeta(record: VaultMetaRecord): Promise<void> {
      const db = await getDb();
      const tx = db.transaction(STORE_META, "readwrite");
      const store = tx.objectStore(STORE_META);
      await putAndWaitForCommit(tx, () => store.put(record));
    },
    async getState(stateKey: string): Promise<VaultStateRecord | undefined> {
      const db = await getDb();
      const tx = db.transaction(STORE_STATE, "readonly");
      const store = tx.objectStore(STORE_STATE);
      return idbRequestToPromise<VaultStateRecord | undefined>(
        store.get(stateKey),
      );
    },
    async putState(stateKey: string, record: VaultStateRecord): Promise<void> {
      const db = await getDb();
      const tx = db.transaction(STORE_STATE, "readwrite");
      const store = tx.objectStore(STORE_STATE);
      await putAndWaitForCommit(tx, () => store.put(record, stateKey));
    },
  };
}

export interface VaultEngine {
  getVaultStatus: (userId: string) => Promise<VaultStatusResult>;
  unlockVault: (input: UnlockVaultInput) => Promise<UnlockVaultResult>;
  lockVault: () => void;
  writeState: (recordKey: string, plaintext: Uint8Array) => Promise<void>;
  readState: (recordKey: string) => Promise<Uint8Array<ArrayBuffer> | null>;
}

interface UnlockedSession {
  userId: string;
  kdf: VaultKdf;
  deviceId: string;
  wrappingKey: CryptoKey;
}

function isPinKdf(kdf: VaultKdf): boolean {
  return kdf === "pin-argon2id-wasm" || kdf === "pin-pbkdf2-sha256";
}

export function createVaultEngine(
  store: VaultStore,
  options: VaultEngineOptions = {},
): VaultEngine {
  let unlockedSession: UnlockedSession | null = null;

  async function deriveWrappingKey(
    kdf: VaultKdf,
    salt: Uint8Array<ArrayBuffer>,
    input: UnlockVaultInput,
    iterations?: number,
  ): Promise<CryptoKey> {
    if (kdf === "webauthn-prf") {
      if (!input.prfBytes) {
        throw new Error("WebAuthn PRF output is required to unlock this vault");
      }
      return derivePrfWrappingKey(input.prfBytes, salt);
    }

    if (typeof input.pin !== "string") {
      throw new Error("Local Vault PIN is required to unlock this vault");
    }

    if (kdf === "pin-argon2id-wasm") {
      if (!options.deriveArgon2idKey) {
        throw new Error(
          "Argon2id WASM KDF adapter is required to unlock this vault",
        );
      }
      return derivePinArgon2idWrappingKey(
        input.pin,
        salt,
        options.deriveArgon2idKey,
      );
    }

    return derivePinWrappingKey(
      input.pin,
      salt,
      iterations ?? PIN_PBKDF2_ITERATIONS,
    );
  }

  return {
    async getVaultStatus(userId: string): Promise<VaultStatusResult> {
      const normalizedUserId = userId.trim();
      if (!normalizedUserId) {
        throw new Error("userId is required");
      }

      const meta = await store.getMeta(normalizedUserId);
      const isUnlockedForUser =
        unlockedSession !== null && unlockedSession.userId === normalizedUserId;

      return {
        initialized: Boolean(meta),
        unlocked: isUnlockedForUser,
        kdf: meta ? meta.kdf : null,
        deviceId: isUnlockedForUser ? unlockedSession!.deviceId : null,
      };
    },

    async unlockVault(input: UnlockVaultInput): Promise<UnlockVaultResult> {
      // Clear any previous in-memory session immediately so a failed unlock
      // attempt cannot leave another user's vault unlocked.
      unlockedSession = null;

      const userId = input.userId.trim();
      if (!userId) {
        input.prfBytes?.fill(0);
        throw new Error("userId is required");
      }

      const hasPrf = input.prfBytes !== undefined;
      const hasPin = input.pin !== undefined;
      if (hasPrf === hasPin) {
        input.prfBytes?.fill(0);
        throw new Error("Provide either WebAuthn PRF bytes or a Local Vault PIN");
      }

      const requestedKdf: VaultKdf = hasPrf
        ? "webauthn-prf"
        : options.deriveArgon2idKey
          ? "pin-argon2id-wasm"
          : "pin-pbkdf2-sha256";

      const existingMeta = await store.getMeta(userId);
      const canaryKey = canaryStateKey(userId);

      if (!existingMeta) {
        const cryptoApi = getCrypto();
        const salt = new Uint8Array(new ArrayBuffer(SALT_BYTES));
        cryptoApi.getRandomValues(salt);
        const iterations =
          requestedKdf === "pin-pbkdf2-sha256"
            ? PIN_PBKDF2_ITERATIONS
            : undefined;

        const wrappingKey = await deriveWrappingKey(
          requestedKdf,
          salt,
          input,
          iterations,
        );

        const deviceId = cryptoApi.randomUUID();
        const canaryPayload: CanaryPayload = {
          magic: VAULT_CANARY_MAGIC,
          userId,
          deviceId,
          createdAt: new Date().toISOString(),
        };
        const canaryBytes = new TextEncoder().encode(
          JSON.stringify(canaryPayload),
        );
        const aad = buildAad(userId, requestedKdf, canaryKey);
        const encryptedCanary = await encryptRecord(wrappingKey, canaryBytes, aad);
        canaryBytes.fill(0);

        const metaRecord: VaultMetaRecord = {
          userId,
          kdf: requestedKdf,
          salt,
          ...(iterations !== undefined ? { iterations } : {}),
          createdAt: canaryPayload.createdAt,
        };

        await store.putState(canaryKey, encryptedCanary);
        await store.putMeta(metaRecord);

        unlockedSession = { userId, kdf: requestedKdf, deviceId, wrappingKey };
        return { unlocked: true, deviceId, kdf: requestedKdf };
      }

      const modeMismatch = hasPrf
        ? existingMeta.kdf !== "webauthn-prf"
        : !isPinKdf(existingMeta.kdf);
      if (modeMismatch) {
        input.prfBytes?.fill(0);
        throw new Error(
          existingMeta.kdf === "webauthn-prf"
            ? "This vault is sealed with WebAuthn PRF. Unlock with your passkey."
            : "This vault is sealed with a Local Vault PIN. Unlock with your PIN.",
        );
      }

      const encryptedCanary = await store.getState(canaryKey);
      if (!encryptedCanary) {
        input.prfBytes?.fill(0);
        throw new Error("Vault canary record is missing");
      }

      const salt = toStandaloneBytes(existingMeta.salt);
      const candidateKey = await deriveWrappingKey(
        existingMeta.kdf,
        salt,
        input,
        existingMeta.iterations,
      );

      let decryptedBytes: Uint8Array<ArrayBuffer>;
      try {
        const aad = buildAad(userId, existingMeta.kdf, canaryKey);
        decryptedBytes = await decryptRecord(candidateKey, encryptedCanary, aad);
      } catch {
        throw new Error(
          existingMeta.kdf === "webauthn-prf"
            ? "Passkey PRF output did not match this vault."
            : "Incorrect Local Vault PIN.",
        );
      }

      let parsedCanary: CanaryPayload;
      try {
        parsedCanary = JSON.parse(
          new TextDecoder().decode(decryptedBytes),
        ) as CanaryPayload;
      } catch {
        throw new Error("Vault canary payload is corrupted");
      } finally {
        decryptedBytes.fill(0);
      }

      if (
        parsedCanary.magic !== VAULT_CANARY_MAGIC ||
        parsedCanary.userId !== userId ||
        typeof parsedCanary.deviceId !== "string" ||
        parsedCanary.deviceId.length === 0
      ) {
        throw new Error("Vault canary verification failed");
      }

      unlockedSession = {
        userId,
        kdf: existingMeta.kdf,
        deviceId: parsedCanary.deviceId,
        wrappingKey: candidateKey,
      };

      return {
        unlocked: true,
        deviceId: parsedCanary.deviceId,
        kdf: existingMeta.kdf,
      };
    },

    lockVault(): void {
      unlockedSession = null;
    },

    async writeState(recordKey: string, plaintext: Uint8Array): Promise<void> {
      if (!unlockedSession) {
        throw new Error("Vault is locked");
      }
      const fullKey = `${unlockedSession.userId}:${recordKey}`;
      const aad = buildAad(unlockedSession.userId, unlockedSession.kdf, fullKey);
      const encrypted = await encryptRecord(
        unlockedSession.wrappingKey,
        plaintext,
        aad,
      );
      await store.putState(fullKey, encrypted);
    },

    async readState(recordKey: string): Promise<Uint8Array<ArrayBuffer> | null> {
      if (!unlockedSession) {
        throw new Error("Vault is locked");
      }
      const fullKey = `${unlockedSession.userId}:${recordKey}`;
      const record = await store.getState(fullKey);
      if (!record) {
        return null;
      }
      const aad = buildAad(unlockedSession.userId, unlockedSession.kdf, fullKey);
      return decryptRecord(unlockedSession.wrappingKey, record, aad);
    },
  };
}
