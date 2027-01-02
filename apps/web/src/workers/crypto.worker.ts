import {
  createIndexedDbVaultStore,
  createVaultEngine,
  type VaultKdf,
  type VaultKeySlotDto,
} from "./vault";
import {
  createMlsIdentity,
  decryptMediaBlobWasm,
  deriveVaultKeyArgon2idWasm,
  encryptMediaBlobWasm,
  getCryptoWasmVersion,
  importMlsSnapshot,
  readMlsPublicKeys,
  type MlsClient,
} from "./wasmCrypto";

export interface WorkerPingRequest {
  id: number;
  type: "ping";
}

export interface WorkerCachePendingRegistrationPrfRequest {
  id: number;
  type: "cachePendingRegistrationPrf";
  userId: string;
  credentialId: string;
  prfBytes: Uint8Array;
}

export interface WorkerSetupAccountVaultRequest {
  id: number;
  type: "setupAccountVault";
  userId: string;
  pin: string;
  prfBytes?: Uint8Array;
  credentialId?: string;
}

export interface WorkerUnlockAccountVaultRequest {
  id: number;
  type: "unlockAccountVault";
  userId: string;
  slots: VaultKeySlotDto[];
  prfBytes?: Uint8Array;
  credentialId?: string;
  pin?: string;
}

export interface WorkerBindPasskeyRequest {
  id: number;
  type: "bindPasskeyToUnlockedVault";
  prfBytes: Uint8Array;
  credentialId: string;
}

export interface WorkerLockVaultRequest {
  id: number;
  type: "lockVault";
}

export interface WorkerGetDevicePublicKeysRequest {
  id: number;
  type: "getDevicePublicKeys";
}

export interface WorkerGenerateKeyPackagesRequest {
  id: number;
  type: "generateKeyPackages";
  count: number;
}

export interface WorkerEncryptMediaRequest {
  id: number;
  type: "encryptMedia";
  plaintext: Uint8Array<ArrayBuffer>;
  aad: Uint8Array<ArrayBuffer>;
}

export interface WorkerDecryptMediaRequest {
  id: number;
  type: "decryptMedia";
  ciphertext: Uint8Array<ArrayBuffer>;
  key: Uint8Array<ArrayBuffer>;
  iv: Uint8Array<ArrayBuffer>;
  sha256: Uint8Array<ArrayBuffer>;
  aad: Uint8Array<ArrayBuffer>;
}

export type CryptoWorkerRequest =
  | WorkerPingRequest
  | WorkerCachePendingRegistrationPrfRequest
  | WorkerSetupAccountVaultRequest
  | WorkerUnlockAccountVaultRequest
  | WorkerBindPasskeyRequest
  | WorkerLockVaultRequest
  | WorkerGetDevicePublicKeysRequest
  | WorkerGenerateKeyPackagesRequest
  | WorkerEncryptMediaRequest
  | WorkerDecryptMediaRequest;

export interface WorkerPongResponse {
  id: number;
  type: "pong";
  version: string;
}

export interface WorkerPendingPrfCachedResponse {
  id: number;
  type: "pendingPrfCached";
}

export interface WorkerAccountVaultSetupResponse {
  id: number;
  type: "accountVaultSetup";
  deviceId: string;
  kdf: VaultKdf;
  slotsToUpload: VaultKeySlotDto[];
}

export interface WorkerAccountVaultUnlockResponse {
  id: number;
  type: "accountVaultUnlockResult";
  unlocked: boolean;
  needsPinToBindPasskey?: boolean;
  deviceId?: string;
  kdf?: VaultKdf;
  newPrfSlot?: VaultKeySlotDto | null;
}

export interface WorkerPasskeyBoundResponse {
  id: number;
  type: "passkeyBound";
  slot: VaultKeySlotDto;
}

export interface WorkerVaultLockedResponse {
  id: number;
  type: "vaultLocked";
}

export interface WorkerDevicePublicKeysResponse {
  id: number;
  type: "devicePublicKeys";
  deviceId: string;
  identityPubKeyB64: string;
  signaturePubKeyB64: string;
}

export interface WorkerKeyPackagesGeneratedResponse {
  id: number;
  type: "keyPackagesGenerated";
  keyPackagesB64: string[];
}

export interface WorkerMediaEncryptedResponse {
  id: number;
  type: "mediaEncrypted";
  ciphertext: Uint8Array<ArrayBuffer>;
  key: Uint8Array<ArrayBuffer>;
  iv: Uint8Array<ArrayBuffer>;
  sha256: Uint8Array<ArrayBuffer>;
}

export interface WorkerMediaDecryptedResponse {
  id: number;
  type: "mediaDecrypted";
  plaintext: Uint8Array<ArrayBuffer>;
}

export interface WorkerErrorResponse {
  id: number;
  type: "error";
  message: string;
}

export type CryptoWorkerResponse =
  | WorkerPongResponse
  | WorkerPendingPrfCachedResponse
  | WorkerAccountVaultSetupResponse
  | WorkerAccountVaultUnlockResponse
  | WorkerPasskeyBoundResponse
  | WorkerVaultLockedResponse
  | WorkerDevicePublicKeysResponse
  | WorkerKeyPackagesGeneratedResponse
  | WorkerMediaEncryptedResponse
  | WorkerMediaDecryptedResponse
  | WorkerErrorResponse;

interface WorkerScopeLike {
  addEventListener: (
    type: "message",
    listener: (event: MessageEvent<CryptoWorkerRequest>) => void,
  ) => void;
  postMessage: (
    message: CryptoWorkerResponse,
    transfer?: Transferable[],
  ) => void;
}

const MLS_STATE_RECORD_KEY = "mls_state";
const workerScope = globalThis as unknown as WorkerScopeLike;
const vault = createVaultEngine(createIndexedDbVaultStore(), {
  deriveArgon2idKey: deriveVaultKeyArgon2idWasm,
});

let activeMlsClient: MlsClient | null = null;
let activeDeviceId: string | null = null;

function clearActiveMls(): void {
  if (activeMlsClient) {
    try {
      activeMlsClient.free();
    } finally {
      activeMlsClient = null;
    }
  }
  activeDeviceId = null;
}

function requireUnlockedMls(): { client: MlsClient; deviceId: string } {
  if (!activeMlsClient || !activeDeviceId) {
    throw new Error("Vault is locked");
  }
  return { client: activeMlsClient, deviceId: activeDeviceId };
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    const chunk = bytes.subarray(offset, offset + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

async function persistMlsSnapshot(client: MlsClient): Promise<void> {
  const snapshot = client.export_snapshot();
  try {
    await vault.writeState(MLS_STATE_RECORD_KEY, snapshot);
  } finally {
    snapshot.fill(0);
  }
}

async function loadOrInitializeMls(
  userId: string,
  deviceId: string,
): Promise<void> {
  try {
    const existingSnapshot = await vault.readState(MLS_STATE_RECORD_KEY);
    if (existingSnapshot) {
      try {
        activeMlsClient = await importMlsSnapshot(existingSnapshot);
      } finally {
        existingSnapshot.fill(0);
      }
    } else {
      const freshClient = await createMlsIdentity(userId, deviceId);
      activeMlsClient = freshClient;
      await persistMlsSnapshot(freshClient);
    }
    activeDeviceId = deviceId;
  } catch (mlsError: unknown) {
    clearActiveMls();
    vault.lockVault();
    throw mlsError;
  }
}

function toErrorMessage(error: unknown): string {
  if (error instanceof Error) {
    return error.message;
  }
  if (typeof error === "string" && error.length > 0) {
    return error;
  }
  return "Crypto worker error";
}

async function handleMessage(message: CryptoWorkerRequest): Promise<void> {
  try {
    switch (message.type) {
      case "ping": {
        const version = await getCryptoWasmVersion();
        workerScope.postMessage({
          id: message.id,
          type: "pong",
          version,
        });
        return;
      }

      case "cachePendingRegistrationPrf": {
        vault.cachePendingRegistrationPrf({
          userId: message.userId,
          credentialId: message.credentialId,
          prfBytes: message.prfBytes,
        });
        workerScope.postMessage({
          id: message.id,
          type: "pendingPrfCached",
        });
        return;
      }

      case "setupAccountVault": {
        clearActiveMls();
        const result = await vault.setupAccountVault({
          userId: message.userId,
          pin: message.pin,
          prfBytes: message.prfBytes,
          credentialId: message.credentialId,
        });
        await loadOrInitializeMls(message.userId, result.deviceId);
        workerScope.postMessage({
          id: message.id,
          type: "accountVaultSetup",
          deviceId: result.deviceId,
          kdf: result.kdf,
          slotsToUpload: result.slotsToUpload,
        });
        return;
      }

      case "unlockAccountVault": {
        clearActiveMls();
        const result = await vault.unlockAccountVault({
          userId: message.userId,
          slots: message.slots,
          prfBytes: message.prfBytes,
          credentialId: message.credentialId,
          pin: message.pin,
        });

        if (!result.unlocked) {
          workerScope.postMessage({
            id: message.id,
            type: "accountVaultUnlockResult",
            unlocked: false,
            needsPinToBindPasskey: result.needsPinToBindPasskey,
          });
          return;
        }

        await loadOrInitializeMls(message.userId, result.deviceId);
        workerScope.postMessage({
          id: message.id,
          type: "accountVaultUnlockResult",
          unlocked: true,
          deviceId: result.deviceId,
          kdf: result.kdf,
          newPrfSlot: result.newPrfSlot,
        });
        return;
      }

      case "bindPasskeyToUnlockedVault": {
        const slot = await vault.bindPasskeyToUnlockedVault({
          prfBytes: message.prfBytes,
          credentialId: message.credentialId,
        });
        workerScope.postMessage({
          id: message.id,
          type: "passkeyBound",
          slot,
        });
        return;
      }

      case "lockVault":
        clearActiveMls();
        vault.lockVault();
        workerScope.postMessage({
          id: message.id,
          type: "vaultLocked",
        });
        return;

      case "getDevicePublicKeys": {
        const { client, deviceId } = requireUnlockedMls();
        const pubKeys = readMlsPublicKeys(client);
        workerScope.postMessage({
          id: message.id,
          type: "devicePublicKeys",
          deviceId,
          identityPubKeyB64: bytesToBase64(pubKeys.identityPubKey),
          signaturePubKeyB64: bytesToBase64(pubKeys.signaturePubKey),
        });
        return;
      }

      case "generateKeyPackages": {
        const { client } = requireUnlockedMls();
        const rawJson = client.generate_key_packages(message.count);
        const keyPackagesB64 = JSON.parse(rawJson) as string[];
        await persistMlsSnapshot(client);
        workerScope.postMessage({
          id: message.id,
          type: "keyPackagesGenerated",
          keyPackagesB64,
        });
        return;
      }

      case "encryptMedia": {
        requireUnlockedMls();
        try {
          const encrypted = await encryptMediaBlobWasm(
            message.plaintext,
            message.aad,
          );
          workerScope.postMessage(
            {
              id: message.id,
              type: "mediaEncrypted",
              ciphertext: encrypted.ciphertext,
              key: encrypted.key,
              iv: encrypted.iv,
              sha256: encrypted.sha256,
            },
            [
              encrypted.ciphertext.buffer,
              encrypted.key.buffer,
              encrypted.iv.buffer,
              encrypted.sha256.buffer,
            ],
          );
        } finally {
          message.plaintext.fill(0);
        }
        return;
      }

      case "decryptMedia": {
        requireUnlockedMls();
        try {
          const plaintext = await decryptMediaBlobWasm(
            message.ciphertext,
            message.key,
            message.iv,
            message.sha256,
            message.aad,
          );
          workerScope.postMessage(
            {
              id: message.id,
              type: "mediaDecrypted",
              plaintext,
            },
            [plaintext.buffer],
          );
        } finally {
          message.key.fill(0);
        }
        return;
      }
    }
  } catch (error: unknown) {
    if (
      (message.type === "cachePendingRegistrationPrf" ||
        message.type === "setupAccountVault" ||
        message.type === "unlockAccountVault" ||
        message.type === "bindPasskeyToUnlockedVault") &&
      message.prfBytes
    ) {
      message.prfBytes.fill(0);
    }
    if (message.type === "encryptMedia") {
      message.plaintext.fill(0);
    }
    if (message.type === "decryptMedia") {
      message.key.fill(0);
    }
    workerScope.postMessage({
      id: message.id,
      type: "error",
      message: toErrorMessage(error),
    });
  }
}

let messageQueue: Promise<void> = Promise.resolve();

workerScope.addEventListener("message", (event) => {
  const message = event.data;
  if (!message || typeof message.id !== "number") {
    return;
  }
  messageQueue = messageQueue.then(
    () => handleMessage(message),
    () => handleMessage(message),
  );
});
