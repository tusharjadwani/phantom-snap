import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import type { CryptoWorkerClient } from "./lib/workerRpc";

function createMockWorkerClient(version = "0.1.0-scaffold"): CryptoWorkerClient {
  return {
    ping: vi.fn().mockResolvedValue({
      id: 1,
      type: "pong",
      version,
    }),
    terminate: vi.fn(),
  };
}

describe("App", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it("renders title, cross-origin isolation badge, and worker pong status", async () => {
    Object.defineProperty(window, "crossOriginIsolated", {
      value: true,
      configurable: true,
    });
    const mockClient = createMockWorkerClient("0.1.0-scaffold");

    render(<App workerClientFactory={() => mockClient} />);

    expect(
      screen.getByRole("heading", { name: "PhantomSnap" }),
    ).toBeDefined();
    expect(screen.getByText("Isolated")).toBeDefined();
    expect(await screen.findByText("Ready (0.1.0-scaffold)")).toBeDefined();
    expect(mockClient.ping).toHaveBeenCalledTimes(1);
  });

  it("warns when window.crossOriginIsolated is false", async () => {
    Object.defineProperty(window, "crossOriginIsolated", {
      value: false,
      configurable: true,
    });
    const mockClient = createMockWorkerClient();

    render(<App workerClientFactory={() => mockClient} />);

    expect(screen.getByText("Not isolated")).toBeDefined();
    expect(await screen.findByText("Ready (0.1.0-scaffold)")).toBeDefined();
  });

  it("checks GET /healthz with credentials when clicking the health button", async () => {
    Object.defineProperty(window, "crossOriginIsolated", {
      value: true,
      configurable: true,
    });
    const mockClient = createMockWorkerClient();
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ status: "ok", service: "phantom-snap-api" }),
    });
    vi.stubGlobal("fetch", fetchMock);

    render(
      <App
        workerClientFactory={() => mockClient}
        apiBaseUrl="http://localhost:8080"
      />,
    );

    await screen.findByText("Ready (0.1.0-scaffold)");
    fireEvent.click(screen.getByRole("button", { name: "Check API Health" }));

    expect(
      await screen.findByText("API ok (phantom-snap-api)"),
    ).toBeDefined();
    expect(fetchMock).toHaveBeenCalledWith("http://localhost:8080/healthz", {
      method: "GET",
      credentials: "include",
      headers: {
        Accept: "application/json",
      },
    });
  });

  it("displays an error alert when the health check request fails", async () => {
    Object.defineProperty(window, "crossOriginIsolated", {
      value: true,
      configurable: true,
    });
    const mockClient = createMockWorkerClient();
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: false,
        status: 503,
      }),
    );

    render(
      <App
        workerClientFactory={() => mockClient}
        apiBaseUrl="http://localhost:8080"
      />,
    );

    await screen.findByText("Ready (0.1.0-scaffold)");
    fireEvent.click(screen.getByRole("button", { name: "Check API Health" }));

    expect(
      await screen.findByRole("alert"),
    ).toBeDefined();
    expect(
      screen.getByText("API check failed: HTTP 503 from http://localhost:8080/healthz"),
    ).toBeDefined();
  });
});
