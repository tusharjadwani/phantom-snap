import cryptoWorkerUrl from "../workers/crypto.worker.ts?worker&url";
import type {
  CryptoWorkerResponse,
  WorkerDevicePublicKeysResponse,
  WorkerKeyPackagesGeneratedResponse,
  WorkerMediaDecryptedResponse,
  WorkerMediaEncryptedResponse,
  WorkerPongResponse,
  WorkerVaultLockedResponse,
  WorkerVaultResetResponse,
  WorkerVaultSlotsUpdatedResponse,
  WorkerVaultStatusResponse,
  WorkerVaultUnlockedResponse,
} from "../workers/crypto.worker";
import { toTrustedWorkerUrl } from "./trustedTypes";

export type {
  WorkerDevicePublicKeysResponse,
  WorkerKeyPackagesGeneratedResponse,
  WorkerMediaDecryptedResponse,
  WorkerMediaEncryptedResponse,
  WorkerPongResponse,
  WorkerVaultLockedResponse,
  WorkerVaultResetResponse,
  WorkerVaultSlotsUpdatedResponse,
  WorkerVaultStatusResponse,
  WorkerVaultUnlockedResponse,
};

export interface UnlockVaultParams {
  userId: string;
  prfBytes?: Uint8Array;
  credentialId?: string;
  pin?: string;
}

export interface AddVaultSlotParams {
  prfBytes?: Uint8Array;
  credentialId?: string;
  pin?: string;
}

export interface RemoveVaultSlotParams {
  slotId?: string;
  credentialId?: string;
}

export interface EncryptMediaParams {
  plaintext: Uint8Array;
  aad: Uint8Array;
}

export interface DecryptMediaParams {
  ciphertext: Uint8Array;
  key: Uint8Array;
  iv: Uint8Array;
  sha256: Uint8Array;
  aad: Uint8Array;
}

export interface CryptoWorkerClient {
  ping: (timeoutMs?: number) => Promise<WorkerPongResponse>;
  getVaultStatus: (
    params: { userId: string },
    timeoutMs?: number,
  ) => Promise<WorkerVaultStatusResponse>;
  unlockVault: (
    params: UnlockVaultParams,
    timeoutMs?: number,
  ) => Promise<WorkerVaultUnlockedResponse>;
  addVaultSlot: (
    params: AddVaultSlotParams,
    timeoutMs?: number,
  ) => Promise<WorkerVaultSlotsUpdatedResponse>;
  removeVaultSlot: (
    params: RemoveVaultSlotParams,
    timeoutMs?: number,
  ) => Promise<WorkerVaultSlotsUpdatedResponse>;
  resetVault: (
    params: { userId: string },
    timeoutMs?: number,
  ) => Promise<WorkerVaultResetResponse>;
  lockVault: (timeoutMs?: number) => Promise<WorkerVaultLockedResponse>;
  getDevicePublicKeys: (
    timeoutMs?: number,
  ) => Promise<WorkerDevicePublicKeysResponse>;
  generateKeyPackages: (
    params: { count: number },
    timeoutMs?: number,
  ) => Promise<WorkerKeyPackagesGeneratedResponse>;
  encryptMedia: (
    params: EncryptMediaParams,
    timeoutMs?: number,
  ) => Promise<WorkerMediaEncryptedResponse>;
  decryptMedia: (
    params: DecryptMediaParams,
    timeoutMs?: number,
  ) => Promise<WorkerMediaDecryptedResponse>;
  terminate: () => void;
}

interface PendingRequest {
  resolve: (response: CryptoWorkerResponse) => void;
  reject: (error: Error) => void;
  timerId: ReturnType<typeof setTimeout>;
}

const DEFAULT_PING_TIMEOUT_MS = 5000;
const DEFAULT_VAULT_TIMEOUT_MS = 15_000;
const DEFAULT_MEDIA_TIMEOUT_MS = 30_000;

function prepareTransferableBytes(
  bytes: Uint8Array,
  zeroizeOnCopy: boolean,
): Uint8Array<ArrayBuffer> {
  if (
    bytes.buffer instanceof ArrayBuffer &&
    bytes.byteOffset === 0 &&
    bytes.byteLength === bytes.buffer.byteLength
  ) {
    return bytes as Uint8Array<ArrayBuffer>;
  }

  const tightCopy = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  tightCopy.set(bytes);
  if (zeroizeOnCopy) {
    bytes.fill(0);
  }
  return tightCopy;
}

function copyStandaloneBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  copy.set(bytes);
  return copy;
}

export function createCryptoWorkerClient(
  workerFactory: () => Worker = () => {
    const trustedUrl = toTrustedWorkerUrl(cryptoWorkerUrl);
    return new Worker(trustedUrl as unknown as URL, {
      type: "module",
    });
  },
): CryptoWorkerClient {
  const worker = workerFactory();
  const pending = new Map<number, PendingRequest>();
  let nextId = 1;

  const rejectAll = (reason: string) => {
    for (const [id, entry] of pending.entries()) {
      clearTimeout(entry.timerId);
      entry.reject(new Error(reason));
      pending.delete(id);
    }
  };

  worker.addEventListener("message", (event: MessageEvent<CryptoWorkerResponse>) => {
    const response = event.data;
    if (!response || typeof response.id !== "number") {
      return;
    }
    const entry = pending.get(response.id);
    if (!entry) {
      return;
    }
    clearTimeout(entry.timerId);
    pending.delete(response.id);

    if (response.type === "error") {
      entry.reject(new Error(response.message));
      return;
    }

    entry.resolve(response);
  });

  worker.addEventListener("error", (event: ErrorEvent) => {
    rejectAll(event.message || "Crypto worker error");
  });

  function sendRequest<TResponse extends CryptoWorkerResponse>(
    buildPayload: (id: number) => {
      message: Record<string, unknown>;
      transfer?: Transferable[];
    },
    expectedType: TResponse["type"],
    timeoutMs: number,
    timeoutMessage: string,
  ): Promise<TResponse> {
    const id = nextId++;
    return new Promise<TResponse>((resolve, reject) => {
      const timerId = setTimeout(() => {
        pending.delete(id);
        reject(new Error(timeoutMessage));
      }, timeoutMs);

      pending.set(id, {
        resolve: (response) => {
          if (response.type !== expectedType) {
            reject(new Error(`Unexpected worker response type: ${response.type}`));
            return;
          }
          resolve(response as TResponse);
        },
        reject,
        timerId,
      });

      const { message, transfer } = buildPayload(id);
      if (transfer && transfer.length > 0) {
        worker.postMessage(message, transfer);
      } else {
        worker.postMessage(message);
      }
    });
  }

  return {
    ping(timeoutMs = DEFAULT_PING_TIMEOUT_MS): Promise<WorkerPongResponse> {
      return sendRequest<WorkerPongResponse>(
        (id) => ({ message: { id, type: "ping" } }),
        "pong",
        timeoutMs,
        "Crypto worker ping timed out",
      );
    },

    getVaultStatus(
      params: { userId: string },
      timeoutMs = DEFAULT_VAULT_TIMEOUT_MS,
    ): Promise<WorkerVaultStatusResponse> {
      return sendRequest<WorkerVaultStatusResponse>(
        (id) => ({
          message: { id, type: "getVaultStatus", userId: params.userId },
        }),
        "vaultStatus",
        timeoutMs,
        "Vault status request timed out",
      );
    },

    unlockVault(
      params: UnlockVaultParams,
      timeoutMs = DEFAULT_VAULT_TIMEOUT_MS,
    ): Promise<WorkerVaultUnlockedResponse> {
      return sendRequest<WorkerVaultUnlockedResponse>(
        (id) => {
          if (params.prfBytes) {
            const transferable = prepareTransferableBytes(params.prfBytes, true);
            return {
              message: {
                id,
                type: "unlockVault",
                userId: params.userId,
                prfBytes: transferable,
                ...(params.credentialId !== undefined
                  ? { credentialId: params.credentialId }
                  : {}),
              },
              // Detach raw PRF key material from the main UI thread immediately.
              transfer: [transferable.buffer],
            };
          }

          return {
            message: {
              id,
              type: "unlockVault",
              userId: params.userId,
              pin: params.pin,
            },
          };
        },
        "vaultUnlocked",
        timeoutMs,
        "Vault unlock timed out",
      );
    },

    addVaultSlot(
      params: AddVaultSlotParams,
      timeoutMs = DEFAULT_VAULT_TIMEOUT_MS,
    ): Promise<WorkerVaultSlotsUpdatedResponse> {
      return sendRequest<WorkerVaultSlotsUpdatedResponse>(
        (id) => {
          if (params.prfBytes) {
            const transferable = prepareTransferableBytes(params.prfBytes, true);
            return {
              message: {
                id,
                type: "addVaultSlot",
                prfBytes: transferable,
                ...(params.credentialId !== undefined
                  ? { credentialId: params.credentialId }
                  : {}),
              },
              transfer: [transferable.buffer],
            };
          }

          return {
            message: {
              id,
              type: "addVaultSlot",
              pin: params.pin,
            },
          };
        },
        "vaultSlotsUpdated",
        timeoutMs,
        "Adding vault unlock method timed out",
      );
    },

    removeVaultSlot(
      params: RemoveVaultSlotParams,
      timeoutMs = DEFAULT_VAULT_TIMEOUT_MS,
    ): Promise<WorkerVaultSlotsUpdatedResponse> {
      return sendRequest<WorkerVaultSlotsUpdatedResponse>(
        (id) => ({
          message: {
            id,
            type: "removeVaultSlot",
            ...(params.slotId !== undefined ? { slotId: params.slotId } : {}),
            ...(params.credentialId !== undefined
              ? { credentialId: params.credentialId }
              : {}),
          },
        }),
        "vaultSlotsUpdated",
        timeoutMs,
        "Removing vault unlock method timed out",
      );
    },

    resetVault(
      params: { userId: string },
      timeoutMs = DEFAULT_VAULT_TIMEOUT_MS,
    ): Promise<WorkerVaultResetResponse> {
      return sendRequest<WorkerVaultResetResponse>(
        (id) => ({
          message: {
            id,
            type: "resetVault",
            userId: params.userId,
          },
        }),
        "vaultReset",
        timeoutMs,
        "Vault reset timed out",
      );
    },

    lockVault(
      timeoutMs = DEFAULT_VAULT_TIMEOUT_MS,
    ): Promise<WorkerVaultLockedResponse> {
      return sendRequest<WorkerVaultLockedResponse>(
        (id) => ({ message: { id, type: "lockVault" } }),
        "vaultLocked",
        timeoutMs,
        "Vault lock timed out",
      );
    },

    getDevicePublicKeys(
      timeoutMs = DEFAULT_VAULT_TIMEOUT_MS,
    ): Promise<WorkerDevicePublicKeysResponse> {
      return sendRequest<WorkerDevicePublicKeysResponse>(
        (id) => ({ message: { id, type: "getDevicePublicKeys" } }),
        "devicePublicKeys",
        timeoutMs,
        "Device public key request timed out",
      );
    },

    generateKeyPackages(
      params: { count: number },
      timeoutMs = DEFAULT_VAULT_TIMEOUT_MS,
    ): Promise<WorkerKeyPackagesGeneratedResponse> {
      return sendRequest<WorkerKeyPackagesGeneratedResponse>(
        (id) => ({
          message: { id, type: "generateKeyPackages", count: params.count },
        }),
        "keyPackagesGenerated",
        timeoutMs,
        "KeyPackage generation timed out",
      );
    },

    encryptMedia(
      params: EncryptMediaParams,
      timeoutMs = DEFAULT_MEDIA_TIMEOUT_MS,
    ): Promise<WorkerMediaEncryptedResponse> {
      return sendRequest<WorkerMediaEncryptedResponse>(
        (id) => {
          const plaintext = prepareTransferableBytes(params.plaintext, true);
          const aad = copyStandaloneBytes(params.aad);
          return {
            message: {
              id,
              type: "encryptMedia",
              plaintext,
              aad,
            },
            transfer: [plaintext.buffer],
          };
        },
        "mediaEncrypted",
        timeoutMs,
        "Media encryption timed out",
      );
    },

    decryptMedia(
      params: DecryptMediaParams,
      timeoutMs = DEFAULT_MEDIA_TIMEOUT_MS,
    ): Promise<WorkerMediaDecryptedResponse> {
      return sendRequest<WorkerMediaDecryptedResponse>(
        (id) => {
          const ciphertext = prepareTransferableBytes(params.ciphertext, false);
          const key = prepareTransferableBytes(params.key, true);
          const iv = copyStandaloneBytes(params.iv);
          const sha256 = copyStandaloneBytes(params.sha256);
          const aad = copyStandaloneBytes(params.aad);
          return {
            message: {
              id,
              type: "decryptMedia",
              ciphertext,
              key,
              iv,
              sha256,
              aad,
            },
            transfer: [ciphertext.buffer, key.buffer],
          };
        },
        "mediaDecrypted",
        timeoutMs,
        "Media decryption timed out",
      );
    },

    terminate() {
      rejectAll("Crypto worker terminated");
      worker.terminate();
    },
  };
}
