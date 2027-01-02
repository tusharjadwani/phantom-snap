import cryptoWorkerUrl from "../workers/crypto.worker.ts?worker&url";
import type {
  CryptoWorkerResponse,
  WorkerAccountVaultSetupResponse,
  WorkerAccountVaultUnlockResponse,
  WorkerDevicePublicKeysResponse,
  WorkerKeyPackagesGeneratedResponse,
  WorkerMediaDecryptedResponse,
  WorkerMediaEncryptedResponse,
  WorkerPasskeyBoundResponse,
  WorkerPendingPrfCachedResponse,
  WorkerPongResponse,
  WorkerVaultLockedResponse,
} from "../workers/crypto.worker";
import type { VaultKeySlotDto } from "../workers/vault";
import { toTrustedWorkerUrl } from "./trustedTypes";

export type {
  WorkerAccountVaultSetupResponse,
  WorkerAccountVaultUnlockResponse,
  WorkerDevicePublicKeysResponse,
  WorkerKeyPackagesGeneratedResponse,
  WorkerMediaDecryptedResponse,
  WorkerMediaEncryptedResponse,
  WorkerPasskeyBoundResponse,
  WorkerPendingPrfCachedResponse,
  WorkerPongResponse,
  WorkerVaultLockedResponse,
};

export interface CachePendingRegistrationPrfParams {
  userId: string;
  credentialId: string;
  prfBytes: Uint8Array;
}

export interface SetupAccountVaultParams {
  userId: string;
  pin: string;
  prfBytes?: Uint8Array;
  credentialId?: string;
}

export interface UnlockAccountVaultParams {
  userId: string;
  slots: VaultKeySlotDto[];
  prfBytes?: Uint8Array;
  credentialId?: string;
  pin?: string;
}

export interface BindPasskeyParams {
  prfBytes: Uint8Array;
  credentialId: string;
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
  cachePendingRegistrationPrf: (
    params: CachePendingRegistrationPrfParams,
    timeoutMs?: number,
  ) => Promise<WorkerPendingPrfCachedResponse>;
  setupAccountVault: (
    params: SetupAccountVaultParams,
    timeoutMs?: number,
  ) => Promise<WorkerAccountVaultSetupResponse>;
  unlockAccountVault: (
    params: UnlockAccountVaultParams,
    timeoutMs?: number,
  ) => Promise<WorkerAccountVaultUnlockResponse>;
  bindPasskeyToUnlockedVault: (
    params: BindPasskeyParams,
    timeoutMs?: number,
  ) => Promise<WorkerPasskeyBoundResponse>;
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

    cachePendingRegistrationPrf(
      params: CachePendingRegistrationPrfParams,
      timeoutMs = DEFAULT_VAULT_TIMEOUT_MS,
    ): Promise<WorkerPendingPrfCachedResponse> {
      return sendRequest<WorkerPendingPrfCachedResponse>(
        (id) => {
          const transferable = prepareTransferableBytes(params.prfBytes, true);
          return {
            message: {
              id,
              type: "cachePendingRegistrationPrf",
              userId: params.userId,
              credentialId: params.credentialId,
              prfBytes: transferable,
            },
            transfer: [transferable.buffer],
          };
        },
        "pendingPrfCached",
        timeoutMs,
        "Caching registration PRF timed out",
      );
    },

    setupAccountVault(
      params: SetupAccountVaultParams,
      timeoutMs = DEFAULT_VAULT_TIMEOUT_MS,
    ): Promise<WorkerAccountVaultSetupResponse> {
      return sendRequest<WorkerAccountVaultSetupResponse>(
        (id) => {
          if (params.prfBytes) {
            const transferable = prepareTransferableBytes(params.prfBytes, true);
            return {
              message: {
                id,
                type: "setupAccountVault",
                userId: params.userId,
                pin: params.pin,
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
              type: "setupAccountVault",
              userId: params.userId,
              pin: params.pin,
            },
          };
        },
        "accountVaultSetup",
        timeoutMs,
        "Account vault setup timed out",
      );
    },

    unlockAccountVault(
      params: UnlockAccountVaultParams,
      timeoutMs = DEFAULT_VAULT_TIMEOUT_MS,
    ): Promise<WorkerAccountVaultUnlockResponse> {
      return sendRequest<WorkerAccountVaultUnlockResponse>(
        (id) => {
          if (params.prfBytes) {
            const transferable = prepareTransferableBytes(params.prfBytes, true);
            return {
              message: {
                id,
                type: "unlockAccountVault",
                userId: params.userId,
                slots: params.slots,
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
              type: "unlockAccountVault",
              userId: params.userId,
              slots: params.slots,
              pin: params.pin,
            },
          };
        },
        "accountVaultUnlockResult",
        timeoutMs,
        "Account vault unlock timed out",
      );
    },

    bindPasskeyToUnlockedVault(
      params: BindPasskeyParams,
      timeoutMs = DEFAULT_VAULT_TIMEOUT_MS,
    ): Promise<WorkerPasskeyBoundResponse> {
      return sendRequest<WorkerPasskeyBoundResponse>(
        (id) => {
          const transferable = prepareTransferableBytes(params.prfBytes, true);
          return {
            message: {
              id,
              type: "bindPasskeyToUnlockedVault",
              prfBytes: transferable,
              credentialId: params.credentialId,
            },
            transfer: [transferable.buffer],
          };
        },
        "passkeyBound",
        timeoutMs,
        "Binding passkey to vault timed out",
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
