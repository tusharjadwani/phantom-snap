import {
  createIndexedDbVaultStore,
  createVaultEngine,
  type VaultKdf,
  type VaultSlotSummary,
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

export interface WorkerGetVaultStatusRequest {
  id: number;
  type: "getVaultStatus";
  userId: string;
}

export interface WorkerUnlockVaultRequest {
  id: number;
  type: "unlockVault";
  userId: string;
  prfBytes?: Uint8Array;
  credentialId?: string;
  pin?: string;
}

export interface WorkerAddVaultSlotRequest {
  id: number;
  type: "addVaultSlot";
  prfBytes?: Uint8Array;
  credentialId?: string;
  pin?: string;
}

export interface WorkerRemoveVaultSlotRequest {
  id: number;
  type: "removeVaultSlot";
  slotId?: string;
  credentialId?: string;
}

export interface WorkerResetVaultRequest {
  id: number;
  type: "resetVault";
  userId: string;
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
  | WorkerGetVaultStatusRequest
  | WorkerUnlockVaultRequest
  | WorkerAddVaultSlotRequest
  | WorkerRemoveVaultSlotRequest
  | WorkerResetVaultRequest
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

export interface WorkerVaultStatusResponse {
  id: number;
  type: "vaultStatus";
  initialized: boolean;
  unlocked: boolean;
  kdf: VaultKdf | null;
  deviceId: string | null;
  slotCount: number;
  hasPrfSlot: boolean;
  hasPinSlot: boolean;
  slots: VaultSlotSummary[];
}

export interface WorkerVaultUnlockedResponse {
  id: number;
  type: "vaultUnlocked";
  unlocked: true;
  deviceId: string;
  kdf: VaultKdf;
}

export interface WorkerVaultSlotsUpdatedResponse {
  id: number;
  type: "vaultSlotsUpdated";
  slots: VaultSlotSummary[];
}

export interface WorkerVaultResetResponse {
  id: number;
  type: "vaultReset";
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
  | WorkerVaultStatusResponse
  | WorkerVaultUnlockedResponse
  | WorkerVaultSlotsUpdatedResponse
  | WorkerVaultResetResponse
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

      case "getVaultStatus": {
        const status = await vault.getVaultStatus(message.userId);
        workerScope.postMessage({
          id: message.id,
          type: "vaultStatus",
          ...status,
        });
        return;
      }

      case "unlockVault": {
        clearActiveMls();
        const result = await vault.unlockVault({
          userId: message.userId,
          prfBytes: message.prfBytes,
          credentialId: message.credentialId,
          pin: message.pin,
        });

        try {
          const existingSnapshot = await vault.readState(MLS_STATE_RECORD_KEY);
          if (existingSnapshot) {
            try {
              activeMlsClient = await importMlsSnapshot(existingSnapshot);
            } finally {
              existingSnapshot.fill(0);
            }
          } else {
            const freshClient = await createMlsIdentity(
              message.userId,
              result.deviceId,
            );
            activeMlsClient = freshClient;
            await persistMlsSnapshot(freshClient);
          }
          activeDeviceId = result.deviceId;
        } catch (mlsError: unknown) {
          clearActiveMls();
          vault.lockVault();
          throw mlsError;
        }

        workerScope.postMessage({
          id: message.id,
          type: "vaultUnlocked",
          unlocked: result.unlocked,
          deviceId: result.deviceId,
          kdf: result.kdf,
        });
        return;
      }

      case "addVaultSlot": {
        const slots = await vault.addVaultSlot({
          prfBytes: message.prfBytes,
          credentialId: message.credentialId,
          pin: message.pin,
        });
        workerScope.postMessage({
          id: message.id,
          type: "vaultSlotsUpdated",
          slots,
        });
        return;
      }

      case "removeVaultSlot": {
        const slots = await vault.removeVaultSlot({
          slotId: message.slotId,
          credentialId: message.credentialId,
        });
        workerScope.postMessage({
          id: message.id,
          type: "vaultSlotsUpdated",
          slots,
        });
        return;
      }

      case "resetVault": {
        clearActiveMls();
        await vault.resetVault(message.userId);
        workerScope.postMessage({
          id: message.id,
          type: "vaultReset",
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
      (message.type === "unlockVault" || message.type === "addVaultSlot") &&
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
