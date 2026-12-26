import cryptoWorkerUrl from "../workers/crypto.worker.ts?worker&url";
import { toTrustedWorkerUrl } from "./trustedTypes";

export interface WorkerPingRequest {
  id: number;
  type: "ping";
}

export interface WorkerPongResponse {
  id: number;
  type: "pong";
  version: string;
}

export interface CryptoWorkerClient {
  ping: (timeoutMs?: number) => Promise<WorkerPongResponse>;
  terminate: () => void;
}

interface PendingRequest {
  resolve: (response: WorkerPongResponse) => void;
  reject: (error: Error) => void;
  timerId: ReturnType<typeof setTimeout>;
}

const DEFAULT_PING_TIMEOUT_MS = 3000;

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

  worker.addEventListener("message", (event: MessageEvent<WorkerPongResponse>) => {
    const response = event.data;
    if (!response || response.type !== "pong") {
      return;
    }
    const entry = pending.get(response.id);
    if (!entry) {
      return;
    }
    clearTimeout(entry.timerId);
    pending.delete(response.id);
    entry.resolve(response);
  });

  worker.addEventListener("error", (event: ErrorEvent) => {
    rejectAll(event.message || "Crypto worker error");
  });

  return {
    ping(timeoutMs = DEFAULT_PING_TIMEOUT_MS): Promise<WorkerPongResponse> {
      const id = nextId++;
      return new Promise<WorkerPongResponse>((resolve, reject) => {
        const timerId = setTimeout(() => {
          pending.delete(id);
          reject(new Error("Crypto worker ping timed out"));
        }, timeoutMs);

        pending.set(id, { resolve, reject, timerId });
        const request: WorkerPingRequest = { id, type: "ping" };
        worker.postMessage(request);
      });
    },
    terminate() {
      rejectAll("Crypto worker terminated");
      worker.terminate();
    },
  };
}
