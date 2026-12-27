import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import type { CryptoWorkerClient } from "./lib/workerRpc";

function createMockWorkerClient(
  overrides: Partial<CryptoWorkerClient> = {},
): CryptoWorkerClient {
  return {
    ping: vi.fn().mockResolvedValue({
      id: 1,
      type: "pong",
      version: "0.1.0-scaffold",
    }),
    getVaultStatus: vi.fn().mockResolvedValue({
      id: 2,
      type: "vaultStatus",
      initialized: false,
      unlocked: false,
      kdf: null,
      deviceId: null,
    }),
    unlockVault: vi.fn().mockResolvedValue({
      id: 3,
      type: "vaultUnlocked",
      unlocked: true,
      deviceId: "device-uuid-1234",
      kdf: "pin-pbkdf2-sha256",
    }),
    lockVault: vi.fn().mockResolvedValue({
      id: 4,
      type: "vaultLocked",
    }),
    terminate: vi.fn(),
    ...overrides,
  };
}

function mockUnauthenticatedFetch() {
  return vi.fn().mockResolvedValue({
    ok: false,
    status: 401,
    statusText: "Unauthorized",
    headers: new Headers(),
  });
}

describe("App", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it("renders title, cross-origin isolation badge, signed-out auth form, and worker status", async () => {
    Object.defineProperty(window, "crossOriginIsolated", {
      value: true,
      configurable: true,
    });
    vi.stubGlobal("fetch", mockUnauthenticatedFetch());
    const mockClient = createMockWorkerClient();

    render(<App workerClientFactory={() => mockClient} />);

    expect(
      screen.getByRole("heading", { name: "PhantomSnap" }),
    ).toBeDefined();
    expect(screen.getByText("Isolated")).toBeDefined();
    expect(await screen.findByText("Ready (0.1.0-scaffold)")).toBeDefined();
    expect(
      await screen.findByRole("button", { name: "Sign In with Passkey" }),
    ).toBeDefined();

    const usernameInput = screen.getByLabelText("Username") as HTMLInputElement;
    expect(usernameInput.getAttribute("autocapitalize")).toBe("none");
    expect(usernameInput.getAttribute("autocorrect")).toBe("off");
    expect(usernameInput.getAttribute("spellcheck")).toBe("false");
    expect(usernameInput.getAttribute("autocomplete")).toBe("username webauthn");
    expect(mockClient.ping).toHaveBeenCalledTimes(1);
  });

  it("trims whitespace from username and renders visible WebAuthn error alert on failed sign-in", async () => {
    Object.defineProperty(window, "crossOriginIsolated", {
      value: true,
      configurable: true,
    });

    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: false,
        status: 401,
        statusText: "Unauthorized",
        headers: new Headers(),
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        headers: new Headers({ "content-type": "application/json" }),
        json: async () => ({
          challenge_id: "chal-1",
          publicKey: {
            challenge: "AQIDBA",
            rpId: "localhost",
            allowCredentials: [
              { id: "BQYHCA", type: "public-key", transports: ["internal"] },
            ],
            extensions: {
              prf: {
                eval: { first: "cGhhbnRvbS1zbmFwLXZhdWx0LXYx" },
              },
            },
          },
        }),
      });
    vi.stubGlobal("fetch", fetchMock);

    Object.defineProperty(navigator, "credentials", {
      value: {
        get: vi
          .fn()
          .mockRejectedValueOnce(
            new DOMException("Passkey prompt was dismissed.", "NotAllowedError"),
          ),
      },
      configurable: true,
    });

    const mockClient = createMockWorkerClient();
    render(<App workerClientFactory={() => mockClient} />);

    const usernameInput = await screen.findByLabelText("Username");
    fireEvent.change(usernameInput, { target: { value: "  alice_01  " } });
    fireEvent.click(screen.getByRole("button", { name: "Sign In with Passkey" }));

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain(
      "NotAllowedError: Passkey prompt was dismissed.",
    );

    // Open collapsible WebAuthn Diagnostics box and verify non-secret metadata only.
    fireEvent.click(screen.getByText("WebAuthn Diagnostics"));
    const diagnosticsEl = screen.getByText("WebAuthn Diagnostics").closest("details");
    expect(diagnosticsEl).not.toBeNull();
    expect(diagnosticsEl!.textContent).toContain("error");
    expect(diagnosticsEl!.textContent).toContain("allowCredentialsCount1");
    expect(diagnosticsEl!.textContent).toContain("prfRequestedtrue");
    expect(diagnosticsEl!.textContent).toContain("prfOutputReceivedfalse");
    expect(diagnosticsEl!.textContent).toContain("NotAllowedError");
    expect(diagnosticsEl!.textContent).not.toContain("chal-1");
    expect(diagnosticsEl!.textContent).not.toContain("AQIDBA");

    expect(fetchMock).toHaveBeenNthCalledWith(2, "/api/v1/auth/login/start", {
      method: "POST",
      credentials: "include",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ username: "alice_01" }),
    });

    // Switching tabs clears stale error alert and stays interactive.
    fireEvent.click(screen.getByRole("tab", { name: "Create Account" }));
    expect(screen.queryByRole("alert")).toBeNull();
    expect(
      screen.getByRole("button", { name: "Create Account with Passkey" }),
    ).toBeDefined();
  });

  it("shows explicit validation alert instead of silent browser validation when username is invalid", async () => {
    Object.defineProperty(window, "crossOriginIsolated", {
      value: true,
      configurable: true,
    });
    vi.stubGlobal("fetch", mockUnauthenticatedFetch());
    const mockClient = createMockWorkerClient();

    render(<App workerClientFactory={() => mockClient} />);

    const usernameInput = await screen.findByLabelText("Username");
    fireEvent.change(usernameInput, { target: { value: "ab" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign In with Passkey" }));

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Username must be 3–32 characters");
  });

  it("warns when window.crossOriginIsolated is false", async () => {
    Object.defineProperty(window, "crossOriginIsolated", {
      value: false,
      configurable: true,
    });
    vi.stubGlobal("fetch", mockUnauthenticatedFetch());
    const mockClient = createMockWorkerClient();

    render(<App workerClientFactory={() => mockClient} />);

    expect(screen.getByText("Not isolated")).toBeDefined();
    expect(await screen.findByText("Ready (0.1.0-scaffold)")).toBeDefined();
  });

  it("restores signed-in session into locked vault view, unlocks with Local Vault PIN, locks, and logs out", async () => {
    Object.defineProperty(window, "crossOriginIsolated", {
      value: true,
      configurable: true,
    });
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/api/v1/auth/me")) {
        return {
          ok: true,
          status: 200,
          headers: new Headers({ "content-type": "application/json" }),
          json: async () => ({
            id: "user-123",
            username: "alice_01",
            tier: "free",
          }),
        };
      }
      if (url.endsWith("/api/v1/auth/passkeys")) {
        return {
          ok: true,
          status: 200,
          headers: new Headers({ "content-type": "application/json" }),
          json: async () => [],
        };
      }
      if (url.endsWith("/api/v1/auth/logout")) {
        return {
          ok: true,
          status: 204,
          headers: new Headers(),
        };
      }
      return {
        ok: false,
        status: 404,
        statusText: "Not Found",
        headers: new Headers(),
      };
    });
    vi.stubGlobal("fetch", fetchMock);

    const mockClient = createMockWorkerClient();

    render(<App workerClientFactory={() => mockClient} />);

    expect(await screen.findByRole("heading", { name: "Unlock Vault" })).toBeDefined();
    expect(screen.getByText("@alice_01")).toBeDefined();

    fireEvent.click(screen.getByRole("button", { name: "Use Local Vault PIN" }));
    fireEvent.change(screen.getByLabelText("Create Local Vault PIN"), {
      target: { value: "super-secret-pin" },
    });
    fireEvent.change(screen.getByLabelText("Confirm Local Vault PIN"), {
      target: { value: "super-secret-pin" },
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Create & Unlock Vault" }),
    );

    expect(await screen.findByText("device-uuid-1234")).toBeDefined();
    expect(screen.getByText("Local Vault PIN")).toBeDefined();
    expect(mockClient.unlockVault).toHaveBeenCalledWith({
      userId: "user-123",
      pin: "super-secret-pin",
    });

    fireEvent.click(screen.getByRole("button", { name: "Lock Vault" }));
    expect(await screen.findByRole("heading", { name: "Unlock Vault" })).toBeDefined();
    expect(mockClient.lockVault).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole("button", { name: "Log Out" }));
    expect(
      await screen.findByRole("button", { name: "Sign In with Passkey" }),
    ).toBeDefined();
    expect(mockClient.lockVault).toHaveBeenCalledTimes(2);
    expect(fetchMock).toHaveBeenLastCalledWith("/api/v1/auth/logout", {
      method: "POST",
      credentials: "include",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
      },
    });
  });

  it("checks GET /healthz with credentials when clicking the health button", async () => {
    Object.defineProperty(window, "crossOriginIsolated", {
      value: true,
      configurable: true,
    });
    const mockClient = createMockWorkerClient();
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: false,
        status: 401,
        statusText: "Unauthorized",
        headers: new Headers(),
      })
      .mockResolvedValueOnce({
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
      vi
        .fn()
        .mockResolvedValueOnce({
          ok: false,
          status: 401,
          statusText: "Unauthorized",
          headers: new Headers(),
        })
        .mockResolvedValueOnce({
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

    expect(await screen.findByRole("alert")).toBeDefined();
    expect(
      screen.getByText(
        "API check failed: HTTP 503 from http://localhost:8080/healthz",
      ),
    ).toBeDefined();
  });
});
