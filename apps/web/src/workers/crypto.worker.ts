export interface WorkerPingRequest {
  id: number;
  type: "ping";
}

export interface WorkerPongResponse {
  id: number;
  type: "pong";
  version: string;
}

interface WorkerScopeLike {
  addEventListener: (
    type: "message",
    listener: (event: MessageEvent<WorkerPingRequest>) => void,
  ) => void;
  postMessage: (message: WorkerPongResponse) => void;
}

const WORKER_VERSION = "0.1.0-scaffold";
const workerScope = globalThis as unknown as WorkerScopeLike;

workerScope.addEventListener("message", (event) => {
  const message = event.data;
  if (message && message.type === "ping") {
    workerScope.postMessage({
      id: message.id,
      type: "pong",
      version: WORKER_VERSION,
    });
  }
});
