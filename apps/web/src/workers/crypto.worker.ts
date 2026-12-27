import {
  createIndexedDbVaultStore,
  createVaultEngine,
  type VaultKdf,
} from "./vault";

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
  pin?: string;
}

export interface WorkerLockVaultRequest {
  id: number;
  type: "lockVault";
}

export type CryptoWorkerRequest =
  | WorkerPingRequest
  | WorkerGetVaultStatusRequest
  | WorkerUnlockVaultRequest
  | WorkerLockVaultRequest;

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
}

export interface WorkerVaultUnlockedResponse {
  id: number;
  type: "vaultUnlocked";
  unlocked: true;
  deviceId: string;
  kdf: VaultKdf;
}

export interface WorkerVaultLockedResponse {
  id: number;
  type: "vaultLocked";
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
  | WorkerVaultLockedResponse
  | WorkerErrorResponse;

interface WorkerScopeLike {
  addEventListener: (
    type: "message",
    listener: (event: MessageEvent<CryptoWorkerRequest>) => void,
  ) => void;
  postMessage: (message: CryptoWorkerResponse) => void;
}

const WORKER_VERSION = "0.1.0-scaffold";
const workerScope = globalThis as unknown as WorkerScopeLike;
const vault = createVaultEngine(createIndexedDbVaultStore());

function toErrorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "Crypto worker error";
}

async function handleMessage(message: CryptoWorkerRequest): Promise<void> {
  try {
    switch (message.type) {
      case "ping":
        workerScope.postMessage({
          id: message.id,
          type: "pong",
          version: WORKER_VERSION,
        });
        return;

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
        const result = await vault.unlockVault({
          userId: message.userId,
          prfBytes: message.prfBytes,
          pin: message.pin,
        });
        workerScope.postMessage({
          id: message.id,
          type: "vaultUnlocked",
          unlocked: result.unlocked,
          deviceId: result.deviceId,
          kdf: result.kdf,
        });
        return;
      }

      case "lockVault":
        vault.lockVault();
        workerScope.postMessage({
          id: message.id,
          type: "vaultLocked",
        });
        return;
    }
  } catch (error: unknown) {
    if (message.type === "unlockVault" && message.prfBytes) {
      message.prfBytes.fill(0);
    }
    workerScope.postMessage({
      id: message.id,
      type: "error",
      message: toErrorMessage(error),
    });
  }
}

workerScope.addEventListener("message", (event) => {
  const message = event.data;
  if (!message || typeof message.id !== "number") {
    return;
  }
  void handleMessage(message);
});
