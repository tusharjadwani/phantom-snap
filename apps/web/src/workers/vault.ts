export type VaultKdf = "webauthn-prf" | "pin-argon2id-wasm";

export type Argon2idKdfAdapter = (
  password: Uint8Array,
  salt: Uint8Array,
) => Promise<Uint8Array>;

export interface VaultEngineOptions {
  deriveArgon2idKey?: Argon2idKdfAdapter;
}

/** Wire DTO matching `shared_proto::VaultKeySlotDto`. */
export interface VaultKeySlotDto {
  slot_id: string;
  kdf: VaultKdf;
  credential_id: string | null;
  salt_b64: string;
  iv_b64: string;
  wrapped_key_b64: string;
  created_at: string | null;
}

export interface VaultStateRecord {
  version: 2;
  iv: Uint8Array<ArrayBuffer>;
  ciphertext: Uint8Array<ArrayBuffer>;
}

export interface VaultStore {
  getState: (stateKey: string) => Promise<VaultStateRecord | undefined>;
  putState: (stateKey: string, record: VaultStateRecord) => Promise<void>;
}

export interface SetupAccountVaultInput {
  userId: string;
  pin: string;
  prfBytes?: Uint8Array;
  credentialId?: string;
}

export interface SetupAccountVaultResult {
  deviceId: string;
  kdf: VaultKdf;
  slotsToUpload: VaultKeySlotDto[];
}

export interface UnlockAccountVaultInput {
  userId: string;
  slots: VaultKeySlotDto[];
  prfBytes?: Uint8Array;
  credentialId?: string;
  pin?: string;
}

export type UnlockAccountVaultResult =
  | {
      unlocked: true;
      deviceId: string;
      kdf: VaultKdf;
      newPrfSlot: VaultKeySlotDto | null;
    }
  | {
      unlocked: false;
      needsPinToBindPasskey: true;
    };

export interface BindPasskeyInput {
  prfBytes: Uint8Array;
  credentialId: string;
}

export interface CachePendingRegistrationPrfInput {
  userId: string;
  credentialId: string;
  prfBytes: Uint8Array;
}

export interface VaultEngine {
  setupAccountVault: (
    input: SetupAccountVaultInput,
  ) => Promise<SetupAccountVaultResult>;
  unlockAccountVault: (
    input: UnlockAccountVaultInput,
  ) => Promise<UnlockAccountVaultResult>;
  bindPasskeyToUnlockedVault: (
    input: BindPasskeyInput,
  ) => Promise<VaultKeySlotDto>;
  cachePendingRegistrationPrf: (
    input: CachePendingRegistrationPrfInput,
  ) => void;
  lockVault: () => void;
  isUnlocked: (userId?: string) => boolean;
  getDeviceId: () => string | null;
  getActiveKdf: () => VaultKdf | null;
  writeState: (recordKey: string, plaintext: Uint8Array) => Promise<void>;
  readState: (recordKey: string) => Promise<Uint8Array<ArrayBuffer> | null>;
}

interface CanaryPayload {
  magic: typeof VAULT_CANARY_MAGIC;
  userId: string;
  deviceId: string;
  createdAt: string;
}

interface PendingPrfBind {
  userId: string;
  credentialId: string | null;
  prfBytes: Uint8Array<ArrayBuffer>;
}

interface UnlockedSession {
  userId: string;
  deviceId: string;
  vaultKey: CryptoKey;
  activeKdf: VaultKdf;
  activeSlot: VaultKeySlotDto;
  activeSlotKek: CryptoKey;
}

const DB_NAME = "phantom_snap_vault";
const DB_VERSION = 2;
const STORE_STATE_V2 = "vault_state_v2";

const PRF_KEY_BYTES = 32;
const AMK_BYTES = 32;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const WRAPPED_KEY_BYTES = 48;
const MIN_PIN_LENGTH = 8;
const HKDF_INFO = "phantom-snap-vault-wrap-v1";
const VAULT_CANARY_MAGIC = "vault-canary-v2";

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

export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    const chunk = bytes.subarray(offset, offset + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlToBytes(raw: string): Uint8Array<ArrayBuffer> {
  const normalized = raw.trim().replace(/-/g, "+").replace(/_/g, "/");
  const paddingLength = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + "=".repeat(paddingLength);
  const binary = atob(padded);
  const bytes = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function canaryStateKey(userId: string): string {
  return `${userId}:canary`;
}

function buildStateAad(
  userId: string,
  recordKey: string,
): Uint8Array<ArrayBuffer> {
  return toStandaloneBytes(
    new TextEncoder().encode(`${userId}:v2:${recordKey}`),
  );
}

function buildSlotAad(
  userId: string,
  slotId: string,
  kdf: VaultKdf,
): Uint8Array<ArrayBuffer> {
  return toStandaloneBytes(
    new TextEncoder().encode(`${userId}:slot:${slotId}:${kdf}`),
  );
}

async function derivePrfKek(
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

async function derivePinArgon2idKek(
  pin: string,
  salt: Uint8Array<ArrayBuffer>,
  deriveArgon2idKey: Argon2idKdfAdapter,
): Promise<CryptoKey> {
  if (pin.length < MIN_PIN_LENGTH) {
    throw new Error(`Vault PIN must be at least ${MIN_PIN_LENGTH} characters.`);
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

async function importAmkKey(
  rawAmk: Uint8Array<ArrayBuffer>,
): Promise<CryptoKey> {
  if (rawAmk.byteLength !== AMK_BYTES) {
    throw new Error(`Expected ${AMK_BYTES}-byte account master key`);
  }
  const cryptoApi = getCrypto();
  return cryptoApi.subtle.importKey(
    "raw",
    rawAmk,
    {
      name: "AES-GCM",
      length: 256,
    },
    false,
    ["encrypt", "decrypt"],
  );
}

async function createWrappedSlot(
  userId: string,
  kdf: VaultKdf,
  slotKek: CryptoKey,
  salt: Uint8Array<ArrayBuffer>,
  rawAmk: Uint8Array<ArrayBuffer>,
  credentialId: string | null,
): Promise<VaultKeySlotDto> {
  const cryptoApi = getCrypto();
  const slotId = cryptoApi.randomUUID();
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
    rawAmk,
  );
  const wrappedBytes = new Uint8Array(wrappedBuf);
  if (wrappedBytes.byteLength !== WRAPPED_KEY_BYTES) {
    throw new Error("Wrapped account master key has unexpected length");
  }
  return {
    slot_id: slotId,
    kdf,
    credential_id: credentialId,
    salt_b64: bytesToBase64Url(salt),
    iv_b64: bytesToBase64Url(iv),
    wrapped_key_b64: bytesToBase64Url(wrappedBytes),
    created_at: new Date().toISOString(),
  };
}

async function unwrapAmk(
  slotKek: CryptoKey,
  slot: VaultKeySlotDto,
  userId: string,
): Promise<Uint8Array<ArrayBuffer>> {
  const cryptoApi = getCrypto();
  const iv = base64UrlToBytes(slot.iv_b64);
  const wrappedKey = base64UrlToBytes(slot.wrapped_key_b64);
  const aad = buildSlotAad(userId, slot.slot_id, slot.kdf);
  const unwrappedBuf = await cryptoApi.subtle.decrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: aad,
    },
    slotKek,
    wrappedKey,
  );
  const rawAmk = new Uint8Array(unwrappedBuf);
  if (rawAmk.byteLength !== AMK_BYTES) {
    rawAmk.fill(0);
    throw new Error("Unwrapped account master key has unexpected length");
  }
  return rawAmk;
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
      version: 2,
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

function parseCanary(
  decryptedBytes: Uint8Array<ArrayBuffer>,
  userId: string,
): CanaryPayload {
  let parsed: CanaryPayload;
  try {
    parsed = JSON.parse(new TextDecoder().decode(decryptedBytes)) as CanaryPayload;
  } catch {
    throw new Error("Vault canary payload is corrupted");
  } finally {
    decryptedBytes.fill(0);
  }

  if (
    parsed.magic !== VAULT_CANARY_MAGIC ||
    parsed.userId !== userId ||
    typeof parsed.deviceId !== "string" ||
    parsed.deviceId.length === 0
  ) {
    throw new Error("Vault canary verification failed");
  }

  return parsed;
}

function openVaultDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);

    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(STORE_STATE_V2)) {
        db.createObjectStore(STORE_STATE_V2);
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
    async getState(stateKey: string): Promise<VaultStateRecord | undefined> {
      const db = await getDb();
      const tx = db.transaction(STORE_STATE_V2, "readonly");
      const store = tx.objectStore(STORE_STATE_V2);
      return idbRequestToPromise<VaultStateRecord | undefined>(
        store.get(stateKey),
      );
    },
    async putState(stateKey: string, record: VaultStateRecord): Promise<void> {
      const db = await getDb();
      const tx = db.transaction(STORE_STATE_V2, "readwrite");
      const store = tx.objectStore(STORE_STATE_V2);
      await putAndWaitForCommit(tx, () => store.put(record, stateKey));
    },
  };
}

export function createVaultEngine(
  store: VaultStore,
  options: VaultEngineOptions = {},
): VaultEngine {
  let unlockedSession: UnlockedSession | null = null;
  let pendingPrfBind: PendingPrfBind | null = null;

  function clearPendingPrfBind(): void {
    if (pendingPrfBind) {
      pendingPrfBind.prfBytes.fill(0);
      pendingPrfBind = null;
    }
  }

  function requireArgon2id(): Argon2idKdfAdapter {
    if (!options.deriveArgon2idKey) {
      throw new Error("Argon2id WASM KDF adapter is required");
    }
    return options.deriveArgon2idKey;
  }

  async function ensureLocalCanary(
    userId: string,
    vaultKey: CryptoKey,
  ): Promise<string> {
    const key = canaryStateKey(userId);
    const aad = buildStateAad(userId, key);
    const existing = await store.getState(key);

    if (existing) {
      const decrypted = await decryptRecord(vaultKey, existing, aad);
      const parsed = parseCanary(decrypted, userId);
      return parsed.deviceId;
    }

    const cryptoApi = getCrypto();
    const deviceId = cryptoApi.randomUUID();
    const canaryBytes = new TextEncoder().encode(
      JSON.stringify({
        magic: VAULT_CANARY_MAGIC,
        userId,
        deviceId,
        createdAt: new Date().toISOString(),
      } satisfies CanaryPayload),
    );
    try {
      const encryptedCanary = await encryptRecord(vaultKey, canaryBytes, aad);
      await store.putState(key, encryptedCanary);
      return deviceId;
    } finally {
      canaryBytes.fill(0);
    }
  }

  return {
    cachePendingRegistrationPrf(input: CachePendingRegistrationPrfInput): void {
      const copy = toStandaloneBytes(input.prfBytes);
      input.prfBytes.fill(0);
      clearPendingPrfBind();

      const userId = input.userId.trim();
      const credentialId = input.credentialId.trim();
      if (!userId || !credentialId || copy.byteLength !== PRF_KEY_BYTES) {
        copy.fill(0);
        return;
      }

      pendingPrfBind = {
        userId,
        credentialId,
        prfBytes: copy,
      };
    },

    async setupAccountVault(
      input: SetupAccountVaultInput,
    ): Promise<SetupAccountVaultResult> {
      unlockedSession = null;
      const userId = input.userId.trim();
      const callerPrf = input.prfBytes
        ? toStandaloneBytes(input.prfBytes)
        : null;
      if (input.prfBytes) {
        input.prfBytes.fill(0);
      }

      const rawAmk = new Uint8Array(new ArrayBuffer(AMK_BYTES));
      let activePrfCopy: Uint8Array<ArrayBuffer> | null = null;
      let activeCredentialId: string | null = null;

      try {
        if (!userId) {
          throw new Error("userId is required");
        }
        if (input.pin.length < MIN_PIN_LENGTH) {
          throw new Error(
            `Vault PIN must be at least ${MIN_PIN_LENGTH} characters.`,
          );
        }

        if (callerPrf && input.credentialId?.trim()) {
          activePrfCopy = callerPrf;
          activeCredentialId = input.credentialId.trim();
          clearPendingPrfBind();
        } else if (
          pendingPrfBind &&
          pendingPrfBind.userId === userId &&
          pendingPrfBind.credentialId
        ) {
          activePrfCopy = toStandaloneBytes(pendingPrfBind.prfBytes);
          activeCredentialId = pendingPrfBind.credentialId;
          clearPendingPrfBind();
        } else {
          clearPendingPrfBind();
        }

        const cryptoApi = getCrypto();
        cryptoApi.getRandomValues(rawAmk);

        const pinSalt = new Uint8Array(new ArrayBuffer(SALT_BYTES));
        cryptoApi.getRandomValues(pinSalt);
        const pinKek = await derivePinArgon2idKek(
          input.pin,
          pinSalt,
          requireArgon2id(),
        );
        const pinSlot = await createWrappedSlot(
          userId,
          "pin-argon2id-wasm",
          pinKek,
          pinSalt,
          rawAmk,
          null,
        );

        const slotsToUpload: VaultKeySlotDto[] = [pinSlot];
        let activeKdf: VaultKdf = "pin-argon2id-wasm";
        let activeSlot: VaultKeySlotDto = pinSlot;
        let activeSlotKek: CryptoKey = pinKek;

        if (activePrfCopy && activeCredentialId) {
          const prfSalt = new Uint8Array(new ArrayBuffer(SALT_BYTES));
          cryptoApi.getRandomValues(prfSalt);
          const prfKek = await derivePrfKek(activePrfCopy, prfSalt);
          const prfSlot = await createWrappedSlot(
            userId,
            "webauthn-prf",
            prfKek,
            prfSalt,
            rawAmk,
            activeCredentialId,
          );
          slotsToUpload.push(prfSlot);
          activeKdf = "webauthn-prf";
          activeSlot = prfSlot;
          activeSlotKek = prfKek;
        }

        const vaultKey = await importAmkKey(rawAmk);
        const key = canaryStateKey(userId);
        const aad = buildStateAad(userId, key);
        const deviceId = cryptoApi.randomUUID();
        const canaryBytes = new TextEncoder().encode(
          JSON.stringify({
            magic: VAULT_CANARY_MAGIC,
            userId,
            deviceId,
            createdAt: new Date().toISOString(),
          } satisfies CanaryPayload),
        );

        try {
          const encryptedCanary = await encryptRecord(vaultKey, canaryBytes, aad);
          await store.putState(key, encryptedCanary);
        } finally {
          canaryBytes.fill(0);
        }

        unlockedSession = {
          userId,
          deviceId,
          vaultKey,
          activeKdf,
          activeSlot,
          activeSlotKek,
        };

        return {
          deviceId,
          kdf: activeKdf,
          slotsToUpload,
        };
      } finally {
        rawAmk.fill(0);
        callerPrf?.fill(0);
        activePrfCopy?.fill(0);
      }
    },

    async unlockAccountVault(
      input: UnlockAccountVaultInput,
    ): Promise<UnlockAccountVaultResult> {
      unlockedSession = null;

      const userId = input.userId.trim();
      const hasPrf = input.prfBytes !== undefined;
      const hasPin = input.pin !== undefined;
      const prfCopy = input.prfBytes ? toStandaloneBytes(input.prfBytes) : null;
      if (input.prfBytes) {
        input.prfBytes.fill(0);
      }

      let rawAmk: Uint8Array<ArrayBuffer> | null = null;
      try {
        if (!userId) {
          throw new Error("userId is required");
        }
        if (hasPrf === hasPin) {
          throw new Error("Provide either WebAuthn PRF bytes or a Vault PIN");
        }

        if (hasPrf && prfCopy) {
          const prfSlots = input.slots.filter(
            (slot) => slot.kdf === "webauthn-prf",
          );
          let orderedSlots = prfSlots;
          if (input.credentialId) {
            const preferred = prfSlots.filter(
              (slot) => slot.credential_id === input.credentialId,
            );
            if (preferred.length > 0) {
              const others = prfSlots.filter(
                (slot) => slot.credential_id !== input.credentialId,
              );
              orderedSlots = [...preferred, ...others];
            }
          }

          for (const slot of orderedSlots) {
            try {
              const salt = base64UrlToBytes(slot.salt_b64);
              const candidateKek = await derivePrfKek(prfCopy, salt);
              rawAmk = await unwrapAmk(candidateKek, slot, userId);
              const vaultKey = await importAmkKey(rawAmk);
              const deviceId = await ensureLocalCanary(userId, vaultKey);

              clearPendingPrfBind();
              unlockedSession = {
                userId,
                deviceId,
                vaultKey,
                activeKdf: "webauthn-prf",
                activeSlot: slot,
                activeSlotKek: candidateKek,
              };

              return {
                unlocked: true,
                deviceId,
                kdf: "webauthn-prf",
                newPrfSlot: null,
              };
            } catch {
              rawAmk?.fill(0);
              rawAmk = null;
            }
          }

          // No matching PRF slot yet — hold PRF bytes in RAM only so the next
          // PIN unlock can silently bind this passkey.
          clearPendingPrfBind();
          pendingPrfBind = {
            userId,
            credentialId: input.credentialId?.trim() || null,
            prfBytes: toStandaloneBytes(prfCopy),
          };
          return {
            unlocked: false,
            needsPinToBindPasskey: true,
          };
        }

        // PIN unlock path.
        const pinSlot = input.slots.find(
          (slot) => slot.kdf === "pin-argon2id-wasm",
        );
        if (!pinSlot) {
          throw new Error("Account Vault PIN slot is missing.");
        }

        const pinSalt = base64UrlToBytes(pinSlot.salt_b64);
        const pinKek = await derivePinArgon2idKek(
          input.pin!,
          pinSalt,
          requireArgon2id(),
        );

        try {
          rawAmk = await unwrapAmk(pinKek, pinSlot, userId);
        } catch {
          throw new Error("Incorrect Vault PIN.");
        }

        let newPrfSlot: VaultKeySlotDto | null = null;
        if (
          pendingPrfBind &&
          pendingPrfBind.userId === userId &&
          pendingPrfBind.credentialId
        ) {
          try {
            const prfSalt = new Uint8Array(new ArrayBuffer(SALT_BYTES));
            getCrypto().getRandomValues(prfSalt);
            const prfKek = await derivePrfKek(pendingPrfBind.prfBytes, prfSalt);
            newPrfSlot = await createWrappedSlot(
              userId,
              "webauthn-prf",
              prfKek,
              prfSalt,
              rawAmk,
              pendingPrfBind.credentialId,
            );
          } finally {
            clearPendingPrfBind();
          }
        }

        const vaultKey = await importAmkKey(rawAmk);
        const deviceId = await ensureLocalCanary(userId, vaultKey);

        unlockedSession = {
          userId,
          deviceId,
          vaultKey,
          activeKdf: "pin-argon2id-wasm",
          activeSlot: pinSlot,
          activeSlotKek: pinKek,
        };

        return {
          unlocked: true,
          deviceId,
          kdf: "pin-argon2id-wasm",
          newPrfSlot,
        };
      } finally {
        rawAmk?.fill(0);
        prfCopy?.fill(0);
      }
    },

    async bindPasskeyToUnlockedVault(
      input: BindPasskeyInput,
    ): Promise<VaultKeySlotDto> {
      const prfCopy = toStandaloneBytes(input.prfBytes);
      input.prfBytes.fill(0);
      let rawAmk: Uint8Array<ArrayBuffer> | null = null;

      try {
        if (!unlockedSession) {
          throw new Error("Vault is locked");
        }
        const credentialId = input.credentialId.trim();
        if (!credentialId) {
          throw new Error("credentialId is required");
        }

        rawAmk = await unwrapAmk(
          unlockedSession.activeSlotKek,
          unlockedSession.activeSlot,
          unlockedSession.userId,
        );
        const salt = new Uint8Array(new ArrayBuffer(SALT_BYTES));
        getCrypto().getRandomValues(salt);
        const prfKek = await derivePrfKek(prfCopy, salt);
        return await createWrappedSlot(
          unlockedSession.userId,
          "webauthn-prf",
          prfKek,
          salt,
          rawAmk,
          credentialId,
        );
      } finally {
        rawAmk?.fill(0);
        prfCopy.fill(0);
      }
    },

    lockVault(): void {
      unlockedSession = null;
      clearPendingPrfBind();
    },

    isUnlocked(userId?: string): boolean {
      if (!unlockedSession) {
        return false;
      }
      if (userId !== undefined) {
        return unlockedSession.userId === userId.trim();
      }
      return true;
    },

    getDeviceId(): string | null {
      return unlockedSession?.deviceId ?? null;
    },

    getActiveKdf(): VaultKdf | null {
      return unlockedSession?.activeKdf ?? null;
    },

    async writeState(recordKey: string, plaintext: Uint8Array): Promise<void> {
      if (!unlockedSession) {
        throw new Error("Vault is locked");
      }
      const fullKey = `${unlockedSession.userId}:${recordKey}`;
      const aad = buildStateAad(unlockedSession.userId, fullKey);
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
      const aad = buildStateAad(unlockedSession.userId, fullKey);
      return decryptRecord(unlockedSession.vaultKey, record, aad);
    },
  };
}
