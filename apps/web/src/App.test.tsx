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
      version: "0.2.0-openmls",
    }),
    getVaultStatus: vi.fn().mockResolvedValue({
      id: 2,
      type: "vaultStatus",
      initialized: false,
      unlocked: false,
      kdf: null,
      deviceId: null,
      slotCount: 0,
      hasPrfSlot: false,
      hasPinSlot: false,
      slots: [],
    }),
    unlockVault: vi.fn().mockResolvedValue({
      id: 3,
      type: "vaultUnlocked",
      unlocked: true,
      deviceId: "device-uuid-1234",
      kdf: "pin-argon2id-wasm",
    }),
    addVaultSlot: vi.fn().mockResolvedValue({
      id: 9,
      type: "vaultSlotsUpdated",
      slots: [
        {
          slotId: "slot-pin-1",
          kdf: "pin-argon2id-wasm",
          createdAt: "2026-12-27T12:00:00Z",
        },
      ],
    }),
    removeVaultSlot: vi.fn().mockResolvedValue({
      id: 10,
      type: "vaultSlotsUpdated",
      slots: [],
    }),
    resetVault: vi.fn().mockResolvedValue({
      id: 11,
      type: "vaultReset",
    }),
    lockVault: vi.fn().mockResolvedValue({
      id: 4,
      type: "vaultLocked",
    }),
    getDevicePublicKeys: vi.fn().mockResolvedValue({
      id: 5,
      type: "devicePublicKeys",
      deviceId: "device-uuid-1234",
      identityPubKeyB64: "AAAA",
      signaturePubKeyB64: "BBBB",
    }),
    generateKeyPackages: vi.fn().mockResolvedValue({
      id: 6,
      type: "keyPackagesGenerated",
      keyPackagesB64: ["CCCC"],
    }),
    encryptMedia: vi.fn().mockResolvedValue({
      id: 7,
      type: "mediaEncrypted",
      ciphertext: new Uint8Array([1]),
      key: new Uint8Array(32),
      iv: new Uint8Array(12),
      sha256: new Uint8Array(32),
    }),
    decryptMedia: vi.fn().mockResolvedValue({
      id: 8,
      type: "mediaDecrypted",
      plaintext: new Uint8Array([1]),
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
    expect(await screen.findByText("Ready (0.2.0-openmls)")).toBeDefined();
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
    expect(await screen.findByText("Ready (0.2.0-openmls)")).toBeDefined();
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

    await screen.findByText("Ready (0.2.0-openmls)");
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

    await screen.findByText("Ready (0.2.0-openmls)");
    fireEvent.click(screen.getByRole("button", { name: "Check API Health" }));

    expect(await screen.findByRole("alert")).toBeDefined();
    expect(
      screen.getByText(
        "API check failed: HTTP 503 from http://localhost:8080/healthz",
      ),
    ).toBeDefined();
  });

  it("shows Link a Device tab and post-link Save a Passkey prompt card with Not Now and Yes actions", async () => {
    Object.defineProperty(window, "crossOriginIsolated", {
      value: true,
      configurable: true,
    });

    const linkedUser = {
      id: "user-linked-1",
      username: "bob_linked",
      tier: "free",
    };

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith("/api/v1/auth/me")) {
        return {
          ok: false,
          status: 401,
          statusText: "Unauthorized",
          headers: new Headers(),
        };
      }
      if (url.endsWith("/api/v1/auth/link/start")) {
        return new Response(
          JSON.stringify({
            link_id: "link_id_0123456789abcdef",
            poll_secret: "poll_secret_0123456789abcdef",
            approve_code: "approve_code_0123456789abcdef",
            pairing_code: "AB23-CD45",
            expires_in_secs: 90,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/api/v1/auth/link/poll")) {
        return new Response(
          JSON.stringify({ status: "approved", user: linkedUser }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/api/v1/auth/passkeys") && (!init?.method || init.method === "GET")) {
        return new Response(JSON.stringify([]), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.endsWith("/api/v1/auth/passkeys/add/start")) {
        return new Response(
          JSON.stringify({
            challenge_id: "chal-prompt-1",
            publicKey: { challenge: "abc" },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/api/v1/auth/passkeys/add/finish")) {
        return new Response(
          JSON.stringify({
            credential_id: "cred-new",
            label: "This Browser",
            created_at: "2026-12-27T12:00:00Z",
          }),
          { status: 201, headers: { "Content-Type": "application/json" } },
        );
      }
      return {
        ok: false,
        status: 404,
        statusText: "Not Found",
        headers: new Headers(),
      };
    });
    vi.stubGlobal("fetch", fetchMock);

    const webauthnMod = await import("./features/auth/webauthn");
    vi.spyOn(webauthnMod, "createPasskeyCredential").mockResolvedValue({
      credential: {
        id: "cred-new",
        rawId: "cred-new",
        type: "public-key",
        response: {
          attestationObject: "att",
          clientDataJSON: "cdj",
        },
        extensions: {},
      },
      prfBytes: new Uint8Array([1, 2, 3, 4]),
      prfEnabled: true,
      returnedExtensionKeys: ["prf"],
      prfRequested: true,
      prfRetriedWithoutExt: false,
    });

    const mockClient = createMockWorkerClient();
    render(<App workerClientFactory={() => mockClient} />);

    const linkTab = await screen.findByRole("tab", { name: "Link a Device" });
    fireEvent.click(linkTab);

    expect(
      await screen.findByRole("heading", { name: "Save a Passkey for This Device?" }, { timeout: 4000 }),
    ).toBeDefined();

    // Test "Yes, Save Passkey" path.
    fireEvent.click(screen.getByRole("button", { name: "Yes, Save Passkey" }));

    expect(
      await screen.findByText(/saved for this device\./i),
    ).toBeDefined();
    expect(
      screen.queryByRole("heading", { name: "Save a Passkey for This Device?" }),
    ).toBeNull();
    expect(
      await screen.findByText("Signed in with a passkey on this browser"),
    ).toBeDefined();
  });

  it("dismisses post-link Save a Passkey prompt cleanly when clicking Not Now", async () => {
    Object.defineProperty(window, "crossOriginIsolated", {
      value: true,
      configurable: true,
    });

    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/api/v1/auth/me")) {
        return {
          ok: false,
          status: 401,
          statusText: "Unauthorized",
          headers: new Headers(),
        };
      }
      if (url.endsWith("/api/v1/auth/link/start")) {
        return new Response(
          JSON.stringify({
            link_id: "link_id_0123456789abcdef",
            poll_secret: "poll_secret_0123456789abcdef",
            approve_code: "approve_code_0123456789abcdef",
            pairing_code: "AB23-CD45",
            expires_in_secs: 90,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/api/v1/auth/link/poll")) {
        return new Response(
          JSON.stringify({
            status: "approved",
            user: { id: "user-linked-2", username: "carol_linked", tier: "free" },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/api/v1/auth/passkeys")) {
        return new Response(JSON.stringify([]), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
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

    fireEvent.click(await screen.findByRole("tab", { name: "Link a Device" }));
    expect(
      await screen.findByRole("heading", { name: "Save a Passkey for This Device?" }, { timeout: 4000 }),
    ).toBeDefined();

    fireEvent.click(screen.getByRole("button", { name: "Not Now" }));
    expect(
      screen.queryByRole("heading", { name: "Save a Passkey for This Device?" }),
    ).toBeNull();
  });

  it("supports Backup PIN and Authorize Another Passkey actions in the unlocked vault panel", async () => {
    Object.defineProperty(window, "crossOriginIsolated", {
      value: true,
      configurable: true,
    });

    const user = {
      id: "user-slots-1",
      username: "dana_01",
      tier: "free",
    };

    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/api/v1/auth/me")) {
        return new Response(JSON.stringify(user), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.endsWith("/api/v1/auth/passkeys")) {
        return new Response(JSON.stringify([]), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.endsWith("/api/v1/auth/login/start")) {
        return new Response(
          JSON.stringify({
            challenge_id: "chal-auth-slot",
            publicKey: { challenge: "AQID" },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/api/v1/auth/login/finish")) {
        return new Response(JSON.stringify(user), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(null, { status: 404 });
    });
    vi.stubGlobal("fetch", fetchMock);

    const webauthnMod = await import("./features/auth/webauthn");
    vi.spyOn(webauthnMod, "getPasskeyCredential").mockResolvedValue({
      credential: {
        id: "cred-second-passkey",
        rawId: "cred-second-passkey",
        type: "public-key",
        response: {
          authenticatorData: "ad",
          clientDataJSON: "cdj",
          signature: "sig",
          userHandle: null,
        },
        extensions: {},
      },
      prfBytes: new Uint8Array(32).fill(0x77),
      prfEnabled: true,
      returnedExtensionKeys: ["prf"],
      prfRequested: true,
      prfRetriedWithoutExt: false,
    });

    const mockClient = createMockWorkerClient({
      getVaultStatus: vi.fn().mockResolvedValue({
        id: 2,
        type: "vaultStatus",
        initialized: true,
        unlocked: true,
        kdf: "webauthn-prf",
        deviceId: "device-slot-123",
        slotCount: 1,
        hasPrfSlot: true,
        hasPinSlot: false,
        slots: [
          {
            slotId: "slot-prf-1",
            kdf: "webauthn-prf",
            credentialId: "cred-first",
            createdAt: "2026-12-27T12:00:00Z",
          },
        ],
      }),
      addVaultSlot: vi
        .fn()
        .mockResolvedValueOnce({
          id: 9,
          type: "vaultSlotsUpdated",
          slots: [
            {
              slotId: "slot-prf-1",
              kdf: "webauthn-prf",
              credentialId: "cred-first",
              createdAt: "2026-12-27T12:00:00Z",
            },
            {
              slotId: "slot-pin-1",
              kdf: "pin-argon2id-wasm",
              createdAt: "2026-12-27T12:05:00Z",
            },
          ],
        })
        .mockResolvedValueOnce({
          id: 10,
          type: "vaultSlotsUpdated",
          slots: [
            {
              slotId: "slot-prf-1",
              kdf: "webauthn-prf",
              credentialId: "cred-first",
              createdAt: "2026-12-27T12:00:00Z",
            },
            {
              slotId: "slot-pin-1",
              kdf: "pin-argon2id-wasm",
              createdAt: "2026-12-27T12:05:00Z",
            },
            {
              slotId: "slot-prf-2",
              kdf: "webauthn-prf",
              credentialId: "cred-second-passkey",
              createdAt: "2026-12-27T12:06:00Z",
            },
          ],
        }),
    });

    render(<App workerClientFactory={() => mockClient} />);

    expect(await screen.findByText("Vault Unlock Methods")).toBeDefined();
    expect(screen.getByText("Passkey PRF (1)")).toBeDefined();

    // Add Backup Vault PIN.
    fireEvent.click(
      screen.getByRole("button", { name: "Add / Update Backup Vault PIN" }),
    );
    fireEvent.change(screen.getByLabelText("Backup Vault PIN"), {
      target: { value: "my-backup-pin-123" },
    });
    fireEvent.change(screen.getByLabelText("Confirm Backup Vault PIN"), {
      target: { value: "my-backup-pin-123" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save Backup PIN" }));

    expect(
      await screen.findByText("Backup Vault PIN saved for this browser."),
    ).toBeDefined();
    expect(screen.getByText("Backup PIN")).toBeDefined();
    expect(mockClient.addVaultSlot).toHaveBeenCalledWith({
      pin: "my-backup-pin-123",
    });

    // Authorize Another Passkey for Vault.
    fireEvent.click(
      screen.getByRole("button", {
        name: "Authorize Another Passkey for Vault",
      }),
    );
    expect(
      await screen.findByText("Passkey authorized for this browser's vault."),
    ).toBeDefined();
    expect(screen.getByText("Passkey PRF (2)")).toBeDefined();
  });

  it("disables PIN unlock when only Passkey PRF is configured and resets local vault behind two-step confirmation", async () => {
    Object.defineProperty(window, "crossOriginIsolated", {
      value: true,
      configurable: true,
    });

    const user = {
      id: "user-reset-ui",
      username: "eve_01",
      tier: "free",
    };

    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/api/v1/auth/me")) {
        return new Response(JSON.stringify(user), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.endsWith("/api/v1/auth/passkeys")) {
        return new Response(JSON.stringify([]), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(null, { status: 404 });
    });
    vi.stubGlobal("fetch", fetchMock);

    const getVaultStatus = vi
      .fn()
      .mockResolvedValueOnce({
        id: 2,
        type: "vaultStatus",
        initialized: true,
        unlocked: false,
        kdf: "webauthn-prf",
        deviceId: null,
        slotCount: 1,
        hasPrfSlot: true,
        hasPinSlot: false,
        slots: [
          {
            slotId: "slot-prf-1",
            kdf: "webauthn-prf",
            createdAt: "2026-12-27T12:00:00Z",
          },
        ],
      })
      .mockResolvedValueOnce({
        id: 3,
        type: "vaultStatus",
        initialized: false,
        unlocked: false,
        kdf: null,
        deviceId: null,
        slotCount: 0,
        hasPrfSlot: false,
        hasPinSlot: false,
        slots: [],
      });

    const mockClient = createMockWorkerClient({ getVaultStatus });
    render(<App workerClientFactory={() => mockClient} />);

    expect(
      await screen.findByRole("heading", { name: "Unlock Vault" }),
    ).toBeDefined();

    // PIN button must be disabled when vault only has Passkey PRF.
    const pinButton = screen.getByRole("button", {
      name: "Use Local Vault PIN",
    }) as HTMLButtonElement;
    expect(pinButton.disabled).toBe(true);

    // Step 1: open inline reset confirmation.
    fireEvent.click(
      screen.getByRole("button", { name: "Reset Local Device Vault" }),
    );
    expect(
      screen.getByText(/Your account and passkeys remain intact/i),
    ).toBeDefined();

    // Cancel hides confirmation without resetting.
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(mockClient.resetVault).not.toHaveBeenCalled();

    // Step 2: reopen and confirm reset.
    fireEvent.click(
      screen.getByRole("button", { name: "Reset Local Device Vault" }),
    );
    fireEvent.click(screen.getByRole("button", { name: "Confirm Reset" }));

    expect(
      await screen.findByText(/Local device vault cleared/i),
    ).toBeDefined();
    expect(mockClient.resetVault).toHaveBeenCalledWith({
      userId: "user-reset-ui",
    });

    // After reset, vault is uninitialized so PIN button is enabled again.
    expect(
      (
        screen.getByRole("button", {
          name: "Use Local Vault PIN",
        }) as HTMLButtonElement
      ).disabled,
    ).toBe(false);
  });
});
