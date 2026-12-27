import cryptoWorkerUrl from "../workers/crypto.worker.ts?worker&url";
import type {
  CryptoWorkerResponse,
  WorkerPongResponse,
  WorkerVaultLockedResponse,
  WorkerVaultStatusResponse,
  WorkerVaultUnlockedResponse,
} from "../workers/crypto.worker";
import { toTrustedWorkerUrl } from "./trustedTypes";

export type {
  WorkerPongResponse,
  WorkerVaultLockedResponse,
  WorkerVaultStatusResponse,
  WorkerVaultUnlockedResponse,
};

export interface UnlockVaultParams {
  userId: string;
  prfBytes?: Uint8Array;
  pin?: string;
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
  lockVault: (timeoutMs?: number) => Promise<WorkerVaultLockedResponse>;
  terminate: () => void;
}

interface PendingRequest {
  resolve: (response: CryptoWorkerResponse) => void;
  reject: (error: Error) => void;
  timerId: ReturnType<typeof setTimeout>;
}

const DEFAULT_PING_TIMEOUT_MS = 3000;
const DEFAULT_VAULT_TIMEOUT_MS = 15_000;

function prepareTransferablePrf(prfBytes: Uint8Array): Uint8Array<ArrayBuffer> {
  if (
    prfBytes.buffer instanceof ArrayBuffer &&
    prfBytes.byteOffset === 0 &&
    prfBytes.byteLength === prfBytes.buffer.byteLength
  ) {
    return prfBytes as Uint8Array<ArrayBuffer>;
  }

  const tightCopy = new Uint8Array(new ArrayBuffer(prfBytes.byteLength));
  tightCopy.set(prfBytes);
  prfBytes.fill(0);
  return tightCopy;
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
            const transferable = prepareTransferablePrf(params.prfBytes);
            return {
              message: {
                id,
                type: "unlockVault",
                userId: params.userId,
                prfBytes: transferable,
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

    terminate() {
      rejectAll("Crypto worker terminated");
      worker.terminate();
    },
  };
}
