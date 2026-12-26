import { useEffect, useState } from "react";
import {
  createCryptoWorkerClient,
  type CryptoWorkerClient,
} from "./lib/workerRpc";

interface HealthResponse {
  status: string;
  service: string;
}

type WorkerState =
  | { kind: "checking" }
  | { kind: "connected"; version: string }
  | { kind: "error"; message: string };

type ApiState =
  | { kind: "idle" }
  | { kind: "checking" }
  | { kind: "ok"; payload: HealthResponse }
  | { kind: "error"; message: string };

export interface AppProps {
  workerClientFactory?: () => CryptoWorkerClient;
  apiBaseUrl?: string;
}

const DEFAULT_API_URL = "http://localhost:8080";

function resolveApiBaseUrl(override?: string): string {
  const configured = override ?? import.meta.env.VITE_API_URL ?? DEFAULT_API_URL;
  return configured.replace(/\/+$/, "");
}

export function App({ workerClientFactory, apiBaseUrl }: AppProps) {
  const isCrossOriginIsolated = Boolean(window.crossOriginIsolated);
  const [workerState, setWorkerState] = useState<WorkerState>({
    kind: "checking",
  });
  const [apiState, setApiState] = useState<ApiState>({ kind: "idle" });

  useEffect(() => {
    let active = true;
    let client: CryptoWorkerClient | null = null;

    if (!workerClientFactory && typeof Worker === "undefined") {
      setWorkerState({ kind: "error", message: "Worker API unavailable" });
      return undefined;
    }

    try {
      client = workerClientFactory
        ? workerClientFactory()
        : createCryptoWorkerClient();

      client
        .ping()
        .then((response) => {
          if (active) {
            setWorkerState({ kind: "connected", version: response.version });
          }
        })
        .catch((error: unknown) => {
          if (active) {
            const message =
              error instanceof Error ? error.message : "Worker ping failed";
            setWorkerState({ kind: "error", message });
          }
        });
    } catch (error: unknown) {
      const message =
        error instanceof Error ? error.message : "Worker init failed";
      setWorkerState({ kind: "error", message });
    }

    return () => {
      active = false;
      client?.terminate();
    };
  }, [workerClientFactory]);

  async function handleCheckApiHealth() {
    setApiState({ kind: "checking" });
    const endpoint = `${resolveApiBaseUrl(apiBaseUrl)}/healthz`;

    try {
      const response = await fetch(endpoint, {
        method: "GET",
        credentials: "include",
        headers: {
          Accept: "application/json",
        },
      });

      if (!response.ok) {
        setApiState({
          kind: "error",
          message: `HTTP ${response.status} from ${endpoint}`,
        });
        return;
      }

      const payload = (await response.json()) as HealthResponse;
      setApiState({ kind: "ok", payload });
    } catch (error: unknown) {
      const message =
        error instanceof Error ? error.message : "Network request failed";
      setApiState({ kind: "error", message });
    }
  }

  return (
    <main className="app-shell">
      <header className="app-header">
        <h1 className="app-title">PhantomSnap</h1>
        <p className="app-subtitle">
          Zero-knowledge security perimeter status
        </p>
      </header>

      <section className="status-list" aria-label="Security perimeter status">
        <div className="status-row">
          <span className="status-label">Cross-Origin Isolation</span>
          <span
            className={
              isCrossOriginIsolated ? "badge badge-ok" : "badge badge-warn"
            }
          >
            {isCrossOriginIsolated ? "Isolated" : "Not isolated"}
          </span>
        </div>

        <div className="status-row">
          <span className="status-label">Crypto Worker</span>
          {workerState.kind === "checking" && (
            <span className="badge badge-neutral">Pinging…</span>
          )}
          {workerState.kind === "connected" && (
            <span className="badge badge-ok">
              Ready ({workerState.version})
            </span>
          )}
          {workerState.kind === "error" && (
            <span className="badge badge-error">{workerState.message}</span>
          )}
        </div>
      </section>

      <section className="actions" aria-label="API health check">
        <button
          type="button"
          className="primary-button"
          onClick={() => void handleCheckApiHealth()}
          disabled={apiState.kind === "checking"}
        >
          {apiState.kind === "checking" ? "Checking…" : "Check API Health"}
        </button>

        {apiState.kind === "ok" && (
          <p className="api-status api-status-ok" role="status">
            API {apiState.payload.status} ({apiState.payload.service})
          </p>
        )}
        {apiState.kind === "error" && (
          <p className="api-status api-status-error" role="alert">
            API check failed: {apiState.message}
          </p>
        )}
      </section>
    </main>
  );
}
