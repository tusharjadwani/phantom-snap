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

export interface VaultKeySlot {
  slotId: string;
  kdf: VaultKdf;
  credentialId?: string;
  salt: Uint8Array<ArrayBuffer>;
  iterations?: number;
  iv: Uint8Array<ArrayBuffer>;
  wrappedKey: Uint8Array<ArrayBuffer>;
  createdAt: string;
}

export interface VaultSlotSummary {
  slotId: string;
  kdf: VaultKdf;
  credentialId?: string;
  createdAt: string;
}

export interface VaultMetaV1 {
  version?: 1;
  userId: string;
  kdf: VaultKdf;
  salt: Uint8Array<ArrayBuffer>;
  iterations?: number;
  createdAt: string;
}

export interface VaultMetaV2 {
  version: 2;
  userId: string;
  createdAt: string;
  slots: VaultKeySlot[];
}

export type VaultMetaRecord = VaultMetaV1 | VaultMetaV2;

export interface VaultStateRecord {
  version: 1;
  iv: Uint8Array<ArrayBuffer>;
  ciphertext: Uint8Array<ArrayBuffer>;
}

export interface VaultStore {
  getMeta: (userId: string) => Promise<VaultMetaRecord | undefined>;
  putMeta: (record: VaultMetaRecord) => Promise<void>;
  deleteMeta: (userId: string) => Promise<void>;
  getState: (stateKey: string) => Promise<VaultStateRecord | undefined>;
  putState: (stateKey: string, record: VaultStateRecord) => Promise<void>;
  deleteStatePrefix: (prefix: string) => Promise<void>;
}

export interface VaultStatusResult {
  initialized: boolean;
  unlocked: boolean;
  kdf: VaultKdf | null;
  deviceId: string | null;
  slotCount: number;
  hasPrfSlot: boolean;
  hasPinSlot: boolean;
  slots: VaultSlotSummary[];
}

export interface UnlockVaultInput {
  userId: string;
  prfBytes?: Uint8Array;
  credentialId?: string;
  pin?: string;
}

export interface UnlockVaultResult {
  unlocked: true;
  deviceId: string;
  kdf: VaultKdf;
}

export interface AddVaultSlotInput {
  prfBytes?: Uint8Array;
  credentialId?: string;
  pin?: string;
}

export interface RemoveVaultSlotInput {
  slotId?: string;
  credentialId?: string;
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
const VMK_BYTES = 32;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const MIN_PIN_LENGTH = 8;
const PIN_PBKDF2_ITERATIONS = 600_000;
const HKDF_INFO = "phantom-snap-vault-wrap-v1";
const VAULT_CANARY_MAGIC = "vault-canary-v1";
const MLS_STATE_RECORD_KEY = "mls_state";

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

function isPinKdf(kdf: VaultKdf): boolean {
  return kdf === "pin-argon2id-wasm" || kdf === "pin-pbkdf2-sha256";
}

function isVaultMetaV2(meta: VaultMetaRecord): meta is VaultMetaV2 {
  return (
    "version" in meta &&
    meta.version === 2 &&
    Array.isArray((meta as VaultMetaV2).slots)
  );
}

function toSlotSummary(slot: VaultKeySlot): VaultSlotSummary {
  return {
    slotId: slot.slotId,
    kdf: slot.kdf,
    ...(slot.credentialId !== undefined
      ? { credentialId: slot.credentialId }
      : {}),
    createdAt: slot.createdAt,
  };
}

function canaryStateKey(userId: string): string {
  return `${userId}:canary`;
}

function buildLegacyV1Aad(
  userId: string,
  kdf: VaultKdf,
  recordKey: string,
): Uint8Array<ArrayBuffer> {
  const encoded = new TextEncoder().encode(`${userId}:${kdf}:${recordKey}`);
  return toStandaloneBytes(encoded);
}

function buildV2StateAad(
  userId: string,
  recordKey: string,
): Uint8Array<ArrayBuffer> {
  const encoded = new TextEncoder().encode(`${userId}:v2:${recordKey}`);
  return toStandaloneBytes(encoded);
}

function buildSlotAad(
  userId: string,
  slotId: string,
  kdf: VaultKdf,
): Uint8Array<ArrayBuffer> {
  const encoded = new TextEncoder().encode(`${userId}:slot:${slotId}:${kdf}`);
  return toStandaloneBytes(encoded);
}

async function derivePrfWrappingKey(
  prfBytes: Uint8Array,
  salt: Uint8Array<ArrayBuffer>,
): Promise<CryptoKey> {
  if (prfBytes.byteLength !== PRF_KEY_BYTES) {
    throw new Error(`Expected ${PRF_KEY_BYTES}-byte WebAuthn PRF output`);
  }

  const cryptoApi = getCrypto();
  const keyInput = toStandaloneBytes(prfBytes);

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
    throw new Error(
      `Local Vault PIN must be at least ${MIN_PIN_LENGTH} characters`,
    );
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
    throw new Error(
      `Local Vault PIN must be at least ${MIN_PIN_LENGTH} characters`,
    );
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

async function importVmkKey(rawVmk: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  if (rawVmk.byteLength !== VMK_BYTES) {
    throw new Error(`Expected ${VMK_BYTES}-byte vault master key`);
  }
  const cryptoApi = getCrypto();
  return cryptoApi.subtle.importKey(
    "raw",
    rawVmk,
    {
      name: "AES-GCM",
      length: 256,
    },
    false,
    ["encrypt", "decrypt"],
  );
}

async function wrapVmk(
  slotKek: CryptoKey,
  rawVmk: Uint8Array<ArrayBuffer>,
  userId: string,
  slotId: string,
  kdf: VaultKdf,
): Promise<{
  iv: Uint8Array<ArrayBuffer>;
  wrappedKey: Uint8Array<ArrayBuffer>;
}> {
  const cryptoApi = getCrypto();
  const iv = new Uint8Array(new ArrayBuffer(IV_BYTES));
  cryptoApi.getRandomValues(iv);
  const aad = buildSlotAad(userId, slotId, kdf);
  const wrappedBuf = await cryptoApi.subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: aad,
    },
    slotKek,
    rawVmk,
  );
  return {
    iv,
    wrappedKey: new Uint8Array(wrappedBuf),
  };
}

async function unwrapVmk(
  slotKek: CryptoKey,
  slot: VaultKeySlot,
  userId: string,
): Promise<Uint8Array<ArrayBuffer>> {
  const cryptoApi = getCrypto();
  const iv = toStandaloneBytes(slot.iv);
  const wrappedKey = toStandaloneBytes(slot.wrappedKey);
  const aad = buildSlotAad(userId, slot.slotId, slot.kdf);
  const unwrappedBuf = await cryptoApi.subtle.decrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: aad,
    },
    slotKek,
    wrappedKey,
  );
  const rawVmk = new Uint8Array(unwrappedBuf);
  if (rawVmk.byteLength !== VMK_BYTES) {
    rawVmk.fill(0);
    throw new Error("Unwrapped vault master key has unexpected length");
  }
  return rawVmk;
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

function parseCanary(decryptedBytes: Uint8Array<ArrayBuffer>, userId: string): CanaryPayload {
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

  return parsedCanary;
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

function putAndWaitForCommit<T>(
  tx: IDBTransaction,
  invoke: () => IDBRequest<T>,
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
    async deleteMeta(userId: string): Promise<void> {
      const db = await getDb();
      const tx = db.transaction(STORE_META, "readwrite");
      const store = tx.objectStore(STORE_META);
      await putAndWaitForCommit(tx, () => store.delete(userId));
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
    async deleteStatePrefix(prefix: string): Promise<void> {
      const db = await getDb();
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(STORE_STATE, "readwrite");
        const store = tx.objectStore(STORE_STATE);
        const range = IDBKeyRange.bound(prefix, `${prefix}\uffff`);
        const cursorRequest = store.openCursor(range);
        let requestError: DOMException | null = null;

        tx.oncomplete = () => resolve();
        tx.onerror = () =>
          reject(
            tx.error ??
              requestError ??
              new Error("IndexedDB delete prefix transaction failed"),
          );
        tx.onabort = () =>
          reject(
            tx.error ??
              requestError ??
              new Error("IndexedDB delete prefix transaction aborted"),
          );

        cursorRequest.onerror = () => {
          requestError = cursorRequest.error;
        };
        cursorRequest.onsuccess = () => {
          const cursor = cursorRequest.result;
          if (!cursor) {
            return;
          }
          if (typeof cursor.key === "string" && cursor.key.startsWith(prefix)) {
            cursor.delete();
          }
          cursor.continue();
        };
      });
    },
  };
}

export interface VaultEngine {
  getVaultStatus: (userId: string) => Promise<VaultStatusResult>;
  unlockVault: (input: UnlockVaultInput) => Promise<UnlockVaultResult>;
  addVaultSlot: (input: AddVaultSlotInput) => Promise<VaultSlotSummary[]>;
  removeVaultSlot: (input: RemoveVaultSlotInput) => Promise<VaultSlotSummary[]>;
  resetVault: (userId: string) => Promise<void>;
  lockVault: () => void;
  writeState: (recordKey: string, plaintext: Uint8Array) => Promise<void>;
  readState: (recordKey: string) => Promise<Uint8Array<ArrayBuffer> | null>;
}

interface UnlockedSession {
  userId: string;
  kdf: VaultKdf;
  deviceId: string;
  vaultKey: CryptoKey;
  activeSlotId: string;
  activeSlotKek: CryptoKey;
}

export function createVaultEngine(
  store: VaultStore,
  options: VaultEngineOptions = {},
): VaultEngine {
  let unlockedSession: UnlockedSession | null = null;

  async function deriveWrappingKey(
    kdf: VaultKdf,
    salt: Uint8Array<ArrayBuffer>,
    input: { prfBytes?: Uint8Array; pin?: string },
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

      if (!meta) {
        return {
          initialized: false,
          unlocked: false,
          kdf: null,
          deviceId: null,
          slotCount: 0,
          hasPrfSlot: false,
          hasPinSlot: false,
          slots: [],
        };
      }

      if (isVaultMetaV2(meta)) {
        const summaries = meta.slots.map(toSlotSummary);
        const hasPrfSlot = meta.slots.some((slot) => slot.kdf === "webauthn-prf");
        const hasPinSlot = meta.slots.some((slot) => isPinKdf(slot.kdf));
        return {
          initialized: true,
          unlocked: isUnlockedForUser,
          kdf: isUnlockedForUser
            ? unlockedSession!.kdf
            : (meta.slots[0]?.kdf ?? null),
          deviceId: isUnlockedForUser ? unlockedSession!.deviceId : null,
          slotCount: meta.slots.length,
          hasPrfSlot,
          hasPinSlot,
          slots: summaries,
        };
      }

      return {
        initialized: true,
        unlocked: isUnlockedForUser,
        kdf: meta.kdf,
        deviceId: isUnlockedForUser ? unlockedSession!.deviceId : null,
        slotCount: 1,
        hasPrfSlot: meta.kdf === "webauthn-prf",
        hasPinSlot: isPinKdf(meta.kdf),
        slots: [
          {
            slotId: "legacy-v1",
            kdf: meta.kdf,
            createdAt: meta.createdAt,
          },
        ],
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

      const prfCopy = input.prfBytes ? toStandaloneBytes(input.prfBytes) : undefined;
      if (input.prfBytes) {
        // Zeroize caller-owned buffer immediately after copying into worker transient buffer.
        input.prfBytes.fill(0);
      }

      try {
        const requestedKdf: VaultKdf = hasPrf
          ? "webauthn-prf"
          : options.deriveArgon2idKey
            ? "pin-argon2id-wasm"
            : "pin-pbkdf2-sha256";

        const existingMeta = await store.getMeta(userId);
        const canaryKey = canaryStateKey(userId);

        // Case 1: New v2 vault creation.
        if (!existingMeta) {
          const cryptoApi = getCrypto();
          const salt = new Uint8Array(new ArrayBuffer(SALT_BYTES));
          cryptoApi.getRandomValues(salt);
          const iterations =
            requestedKdf === "pin-pbkdf2-sha256"
              ? PIN_PBKDF2_ITERATIONS
              : undefined;

          const slotKek = await deriveWrappingKey(
            requestedKdf,
            salt,
            { prfBytes: prfCopy, pin: input.pin },
            iterations,
          );

          const rawVmk = new Uint8Array(new ArrayBuffer(VMK_BYTES));
          cryptoApi.getRandomValues(rawVmk);
          const createdAt = new Date().toISOString();
          const slotId = cryptoApi.randomUUID();
          const deviceId = cryptoApi.randomUUID();
          const canaryBytes = new TextEncoder().encode(
            JSON.stringify({
              magic: VAULT_CANARY_MAGIC,
              userId,
              deviceId,
              createdAt,
            } satisfies CanaryPayload),
          );

          try {
            const vaultKey = await importVmkKey(rawVmk);
            const { iv, wrappedKey } = await wrapVmk(
              slotKek,
              rawVmk,
              userId,
              slotId,
              requestedKdf,
            );
            const canaryAad = buildV2StateAad(userId, canaryKey);
            const encryptedCanary = await encryptRecord(
              vaultKey,
              canaryBytes,
              canaryAad,
            );

            const initialSlot: VaultKeySlot = {
              slotId,
              kdf: requestedKdf,
              ...(requestedKdf === "webauthn-prf" &&
              input.credentialId !== undefined
                ? { credentialId: input.credentialId }
                : {}),
              salt,
              ...(iterations !== undefined ? { iterations } : {}),
              iv,
              wrappedKey,
              createdAt,
            };

            const metaRecord: VaultMetaV2 = {
              version: 2,
              userId,
              createdAt,
              slots: [initialSlot],
            };

            await store.putState(canaryKey, encryptedCanary);
            await store.putMeta(metaRecord);

            unlockedSession = {
              userId,
              kdf: requestedKdf,
              deviceId,
              vaultKey,
              activeSlotId: slotId,
              activeSlotKek: slotKek,
            };
            return { unlocked: true, deviceId, kdf: requestedKdf };
          } finally {
            rawVmk.fill(0);
            canaryBytes.fill(0);
          }
        }

        const encryptedCanary = await store.getState(canaryKey);
        if (!encryptedCanary) {
          throw new Error("Vault canary record is missing");
        }

        // Case 2: Existing v2 multi-slot vault.
        if (isVaultMetaV2(existingMeta)) {
          const matchingSlots = existingMeta.slots.filter((slot) =>
            hasPrf ? slot.kdf === "webauthn-prf" : isPinKdf(slot.kdf),
          );

          if (matchingSlots.length === 0) {
            throw new Error(
              hasPrf
                ? "This vault does not have a WebAuthn PRF unlock slot. Unlock with your Local Vault PIN."
                : "This vault is sealed with WebAuthn PRF and has no Backup PIN. Unlock with your passkey.",
            );
          }

          let orderedSlots = matchingSlots;
          if (hasPrf && input.credentialId) {
            const preferred = matchingSlots.filter(
              (slot) => slot.credentialId === input.credentialId,
            );
            if (preferred.length > 0) {
              const others = matchingSlots.filter(
                (slot) => slot.credentialId !== input.credentialId,
              );
              orderedSlots = [...preferred, ...others];
            }
          }

          const canaryAad = buildV2StateAad(userId, canaryKey);
          for (const slot of orderedSlots) {
            const salt = toStandaloneBytes(slot.salt);
            const candidateKek = await deriveWrappingKey(
              slot.kdf,
              salt,
              { prfBytes: prfCopy, pin: input.pin },
              slot.iterations,
            );

            let rawVmk: Uint8Array<ArrayBuffer> | null = null;
            try {
              rawVmk = await unwrapVmk(candidateKek, slot, userId);
              const vaultKey = await importVmkKey(rawVmk);
              const decryptedCanary = await decryptRecord(
                vaultKey,
                encryptedCanary,
                canaryAad,
              );
              const parsedCanary = parseCanary(decryptedCanary, userId);

              unlockedSession = {
                userId,
                kdf: slot.kdf,
                deviceId: parsedCanary.deviceId,
                vaultKey,
                activeSlotId: slot.slotId,
                activeSlotKek: candidateKek,
              };
              return {
                unlocked: true,
                deviceId: parsedCanary.deviceId,
                kdf: slot.kdf,
              };
            } catch {
              // Try next matching slot.
            } finally {
              rawVmk?.fill(0);
            }
          }

          throw new Error(
            hasPrf
              ? "Passkey PRF output did not match this vault."
              : "Incorrect Local Vault PIN.",
          );
        }

        // Case 3: Legacy v1 vault -> verify and transparently migrate to v2.
        const modeMismatch = hasPrf
          ? existingMeta.kdf !== "webauthn-prf"
          : !isPinKdf(existingMeta.kdf);
        if (modeMismatch) {
          throw new Error(
            existingMeta.kdf === "webauthn-prf"
              ? "This vault is sealed with WebAuthn PRF. Unlock with your passkey."
              : "This vault is sealed with a Local Vault PIN. Unlock with your PIN.",
          );
        }

        const salt = toStandaloneBytes(existingMeta.salt);
        const candidateKek = await deriveWrappingKey(
          existingMeta.kdf,
          salt,
          { prfBytes: prfCopy, pin: input.pin },
          existingMeta.iterations,
        );

        let decryptedBytes: Uint8Array<ArrayBuffer>;
        try {
          const legacyCanaryAad = buildLegacyV1Aad(
            userId,
            existingMeta.kdf,
            canaryKey,
          );
          decryptedBytes = await decryptRecord(
            candidateKek,
            encryptedCanary,
            legacyCanaryAad,
          );
        } catch {
          throw new Error(
            existingMeta.kdf === "webauthn-prf"
              ? "Passkey PRF output did not match this vault."
              : "Incorrect Local Vault PIN.",
          );
        }

        const parsedCanary = parseCanary(decryptedBytes, userId);

        const mlsKey = `${userId}:${MLS_STATE_RECORD_KEY}`;
        const legacyMlsRecord = await store.getState(mlsKey);
        let mlsPlaintext: Uint8Array<ArrayBuffer> | null = null;
        const cryptoApi = getCrypto();
        const rawVmk = new Uint8Array(new ArrayBuffer(VMK_BYTES));
        cryptoApi.getRandomValues(rawVmk);
        const migratedCanaryBytes = new TextEncoder().encode(
          JSON.stringify(parsedCanary),
        );

        try {
          if (legacyMlsRecord) {
            const legacyMlsAad = buildLegacyV1Aad(
              userId,
              existingMeta.kdf,
              mlsKey,
            );
            mlsPlaintext = await decryptRecord(
              candidateKek,
              legacyMlsRecord,
              legacyMlsAad,
            );
          }

          const vaultKey = await importVmkKey(rawVmk);
          const slotId = cryptoApi.randomUUID();
          const { iv, wrappedKey } = await wrapVmk(
            candidateKek,
            rawVmk,
            userId,
            slotId,
            existingMeta.kdf,
          );

          const v2CanaryAad = buildV2StateAad(userId, canaryKey);
          const reencryptedCanary = await encryptRecord(
            vaultKey,
            migratedCanaryBytes,
            v2CanaryAad,
          );

          await store.putState(canaryKey, reencryptedCanary);

          if (mlsPlaintext) {
            const v2MlsAad = buildV2StateAad(userId, mlsKey);
            const reencryptedMls = await encryptRecord(
              vaultKey,
              mlsPlaintext,
              v2MlsAad,
            );
            await store.putState(mlsKey, reencryptedMls);
          }

          const initialSlot: VaultKeySlot = {
            slotId,
            kdf: existingMeta.kdf,
            ...(existingMeta.kdf === "webauthn-prf" &&
            input.credentialId !== undefined
              ? { credentialId: input.credentialId }
              : {}),
            salt,
            ...(existingMeta.iterations !== undefined
              ? { iterations: existingMeta.iterations }
              : {}),
            iv,
            wrappedKey,
            createdAt: existingMeta.createdAt,
          };

          const migratedMeta: VaultMetaV2 = {
            version: 2,
            userId,
            createdAt: existingMeta.createdAt,
            slots: [initialSlot],
          };

          await store.putMeta(migratedMeta);

          unlockedSession = {
            userId,
            kdf: existingMeta.kdf,
            deviceId: parsedCanary.deviceId,
            vaultKey,
            activeSlotId: slotId,
            activeSlotKek: candidateKek,
          };

          return {
            unlocked: true,
            deviceId: parsedCanary.deviceId,
            kdf: existingMeta.kdf,
          };
        } finally {
          rawVmk.fill(0);
          migratedCanaryBytes.fill(0);
          mlsPlaintext?.fill(0);
        }
      } finally {
        prfCopy?.fill(0);
      }
    },

    async addVaultSlot(input: AddVaultSlotInput): Promise<VaultSlotSummary[]> {
      const hasPrf = input.prfBytes !== undefined;
      const hasPin = input.pin !== undefined;
      const prfCopy = input.prfBytes ? toStandaloneBytes(input.prfBytes) : undefined;
      if (input.prfBytes) {
        input.prfBytes.fill(0);
      }

      let rawVmk: Uint8Array<ArrayBuffer> | null = null;
      try {
        if (!unlockedSession) {
          throw new Error("Vault is locked");
        }
        if (hasPrf === hasPin) {
          throw new Error(
            "Provide either WebAuthn PRF bytes or a Local Vault PIN",
          );
        }

        const meta = await store.getMeta(unlockedSession.userId);
        if (!meta || !isVaultMetaV2(meta)) {
          throw new Error("Multi-slot unlock requires an upgraded v2 vault");
        }

        const activeSlot = meta.slots.find(
          (slot) => slot.slotId === unlockedSession!.activeSlotId,
        );
        if (!activeSlot) {
          throw new Error(
            "Active unlock slot was removed. Lock and unlock with a remaining method first.",
          );
        }

        rawVmk = await unwrapVmk(
          unlockedSession.activeSlotKek,
          activeSlot,
          unlockedSession.userId,
        );

        const newKdf: VaultKdf = hasPrf
          ? "webauthn-prf"
          : options.deriveArgon2idKey
            ? "pin-argon2id-wasm"
            : "pin-pbkdf2-sha256";

        const cryptoApi = getCrypto();
        const salt = new Uint8Array(new ArrayBuffer(SALT_BYTES));
        cryptoApi.getRandomValues(salt);
        const iterations =
          newKdf === "pin-pbkdf2-sha256" ? PIN_PBKDF2_ITERATIONS : undefined;

        const newSlotKek = await deriveWrappingKey(
          newKdf,
          salt,
          { prfBytes: prfCopy, pin: input.pin },
          iterations,
        );

        const slotId = cryptoApi.randomUUID();
        const createdAt = new Date().toISOString();
        const { iv, wrappedKey } = await wrapVmk(
          newSlotKek,
          rawVmk,
          unlockedSession.userId,
          slotId,
          newKdf,
        );

        const newSlot: VaultKeySlot = {
          slotId,
          kdf: newKdf,
          ...(newKdf === "webauthn-prf" && input.credentialId !== undefined
            ? { credentialId: input.credentialId }
            : {}),
          salt,
          ...(iterations !== undefined ? { iterations } : {}),
          iv,
          wrappedKey,
          createdAt,
        };

        const filteredSlots = meta.slots.filter((slot) => {
          if (newKdf === "webauthn-prf") {
            return !(
              slot.kdf === "webauthn-prf" &&
              input.credentialId !== undefined &&
              slot.credentialId === input.credentialId
            );
          }
          return !isPinKdf(slot.kdf);
        });

        const updatedSlots = [...filteredSlots, newSlot];
        const updatedMeta: VaultMetaV2 = {
          version: 2,
          userId: meta.userId,
          createdAt: meta.createdAt,
          slots: updatedSlots,
        };

        await store.putMeta(updatedMeta);

        // If the slot we replaced was the currently active slot, promote the replacement
        // so subsequent addVaultSlot calls remain valid without requiring a re-unlock.
        const stillHasActive = updatedSlots.some(
          (slot) => slot.slotId === unlockedSession!.activeSlotId,
        );
        if (!stillHasActive) {
          unlockedSession = {
            ...unlockedSession,
            kdf: newSlot.kdf,
            activeSlotId: newSlot.slotId,
            activeSlotKek: newSlotKek,
          };
        }

        return updatedSlots.map(toSlotSummary);
      } finally {
        rawVmk?.fill(0);
        prfCopy?.fill(0);
      }
    },

    async removeVaultSlot(
      input: RemoveVaultSlotInput,
    ): Promise<VaultSlotSummary[]> {
      if (!unlockedSession) {
        throw new Error("Vault is locked");
      }
      if (!input.slotId && !input.credentialId) {
        throw new Error("Provide a slotId or credentialId to remove");
      }

      const meta = await store.getMeta(unlockedSession.userId);
      if (!meta || !isVaultMetaV2(meta)) {
        throw new Error("Multi-slot unlock requires an upgraded v2 vault");
      }

      const remaining = meta.slots.filter((slot) => {
        if (input.slotId && slot.slotId === input.slotId) {
          return false;
        }
        if (input.credentialId && slot.credentialId === input.credentialId) {
          return false;
        }
        return true;
      });

      if (remaining.length === 0) {
        throw new Error("Cannot remove the last vault unlock method");
      }

      if (remaining.length === meta.slots.length) {
        return meta.slots.map(toSlotSummary);
      }

      const updatedMeta: VaultMetaV2 = {
        version: 2,
        userId: meta.userId,
        createdAt: meta.createdAt,
        slots: remaining,
      };
      await store.putMeta(updatedMeta);
      return remaining.map(toSlotSummary);
    },

    async resetVault(userId: string): Promise<void> {
      const normalizedUserId = userId.trim();
      if (!normalizedUserId) {
        throw new Error("userId is required");
      }

      unlockedSession = null;
      await store.deleteMeta(normalizedUserId);
      await store.deleteStatePrefix(`${normalizedUserId}:`);
    },

    lockVault(): void {
      unlockedSession = null;
    },

    async writeState(recordKey: string, plaintext: Uint8Array): Promise<void> {
      if (!unlockedSession) {
        throw new Error("Vault is locked");
      }
      const fullKey = `${unlockedSession.userId}:${recordKey}`;
      const aad = buildV2StateAad(unlockedSession.userId, fullKey);
      const encrypted = await encryptRecord(
        unlockedSession.vaultKey,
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
      const aad = buildV2StateAad(unlockedSession.userId, fullKey);
      return decryptRecord(unlockedSession.vaultKey, record, aad);
    },
  };
}
