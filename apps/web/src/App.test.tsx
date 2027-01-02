import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import type { VaultKeySlotDto } from "./lib/api";
import type { CryptoWorkerClient } from "./lib/workerRpc";

const PIN_SLOT: VaultKeySlotDto = {
  slot_id: "018f0000-0000-7000-8000-000000000001",
  kdf: "pin-argon2id-wasm",
  credential_id: null,
  salt_b64: "AAAAAAAAAAAAAAAAAAAAAA",
  iv_b64: "BBBBBBBBBBBBBBBB",
  wrapped_key_b64:
    "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
  created_at: "2027-01-02T12:00:00Z",
};

const PRF_SLOT_A: VaultKeySlotDto = {
  slot_id: "018f0000-0000-7000-8000-000000000002",
  kdf: "webauthn-prf",
  credential_id: "cred-a",
  salt_b64: "DDDDDDDDDDDDDDDDDDDDDD",
  iv_b64: "EEEEEEEEEEEEEEEE",
  wrapped_key_b64:
    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
  created_at: "2027-01-02T12:00:00Z",
};

const PRF_SLOT_B: VaultKeySlotDto = {
  slot_id: "018f0000-0000-7000-8000-000000000003",
  kdf: "webauthn-prf",
  credential_id: "cred-b",
  salt_b64: "GGGGGGGGGGGGGGGGGGGGGG",
  iv_b64: "HHHHHHHHHHHHHHHH",
  wrapped_key_b64:
    "IIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIII",
  created_at: "2027-01-02T12:05:00Z",
};

function createMockWorkerClient(
  overrides: Partial<CryptoWorkerClient> = {},
): CryptoWorkerClient {
  return {
    ping: vi.fn().mockResolvedValue({
      id: 1,
      type: "pong",
      version: "0.2.0-openmls",
    }),
    cachePendingRegistrationPrf: vi.fn().mockResolvedValue({
      id: 2,
      type: "pendingPrfCached",
    }),
    setupAccountVault: vi.fn().mockResolvedValue({
      id: 3,
      type: "accountVaultSetup",
      deviceId: "device-uuid-1234",
      kdf: "pin-argon2id-wasm",
      slotsToUpload: [PIN_SLOT],
    }),
    unlockAccountVault: vi.fn().mockResolvedValue({
      id: 4,
      type: "accountVaultUnlockResult",
      unlocked: true,
      deviceId: "device-uuid-1234",
      kdf: "pin-argon2id-wasm",
      newPrfSlot: null,
    }),
    bindPasskeyToUnlockedVault: vi.fn().mockResolvedValue({
      id: 5,
      type: "passkeyBound",
      slot: PRF_SLOT_B,
    }),
    lockVault: vi.fn().mockResolvedValue({
      id: 6,
      type: "vaultLocked",
    }),
    getDevicePublicKeys: vi.fn().mockResolvedValue({
      id: 7,
      type: "devicePublicKeys",
      deviceId: "device-uuid-1234",
      identityPubKeyB64: "AAAA",
      signaturePubKeyB64: "BBBB",
    }),
    generateKeyPackages: vi.fn().mockResolvedValue({
      id: 8,
      type: "keyPackagesGenerated",
      keyPackagesB64: ["CCCC"],
    }),
    encryptMedia: vi.fn().mockResolvedValue({
      id: 9,
      type: "mediaEncrypted",
      ciphertext: new Uint8Array([1]),
      key: new Uint8Array(32),
      iv: new Uint8Array(12),
      sha256: new Uint8Array(32),
    }),
    decryptMedia: vi.fn().mockResolvedValue({
      id: 10,
      type: "mediaDecrypted",
      plaintext: new Uint8Array([1]),
    }),
    terminate: vi.fn(),
    ...overrides,
  };
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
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
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(jsonResponse({ error: "unauthorized" }, 401)),
    );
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
  });

  it("shows mandatory Set Your Account Vault Lock panel when configured is false and initializes account vault", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === "/api/v1/auth/me") {
        return jsonResponse({ id: "user-1", username: "alice", tier: "free" });
      }
      if (url === "/api/v1/vault/slots" && (!init?.method || init.method === "GET")) {
        return jsonResponse({ configured: false, slots: [] });
      }
      if (url === "/api/v1/vault/init" && init?.method === "POST") {
        return jsonResponse({ configured: true, slots: [PIN_SLOT, PRF_SLOT_A] }, 201);
      }
      if (url === "/api/v1/auth/passkeys") {
        return jsonResponse([]);
      }
      return jsonResponse({}, 404);
    });
    vi.stubGlobal("fetch", fetchMock);

    const mockClient = createMockWorkerClient({
      setupAccountVault: vi.fn().mockResolvedValue({
        id: 3,
        type: "accountVaultSetup",
        deviceId: "device-uuid-new",
        kdf: "webauthn-prf",
        slotsToUpload: [PIN_SLOT, PRF_SLOT_A],
      }),
    });

    render(<App workerClientFactory={() => mockClient} />);

    expect(
      await screen.findByRole("heading", { name: "Set Your Account Vault Lock" }),
    ).toBeDefined();
    expect(
      screen.getByText(
        "This Vault Lock secures your encryption keys across all your devices.",
      ),
    ).toBeDefined();

    fireEvent.change(screen.getByLabelText("Vault PIN"), {
      target: { value: "my-strong-pin" },
    });
    fireEvent.change(screen.getByLabelText("Confirm Vault PIN"), {
      target: { value: "my-strong-pin" },
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Set Vault Lock & Continue" }),
    );

    expect(await screen.findByText("Unlocked")).toBeDefined();
    expect(mockClient.setupAccountVault).toHaveBeenCalledWith({
      userId: "user-1",
      pin: "my-strong-pin",
    });

    // Legacy buttons must NOT exist in the unlocked view.
    expect(
      screen.queryByRole("button", {
        name: "Authorize Another Passkey for Vault",
      }),
    ).toBeNull();
    expect(
      screen.queryByRole("button", { name: "Reset Local Device Vault" }),
    ).toBeNull();
    expect(
      screen.queryByRole("button", { name: /Backup Vault PIN/i }),
    ).toBeNull();
  });

  it("shows Unlock with Passkey and direct Vault PIN form without Reset button, and silently uploads newPrfSlot on PIN unlock", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === "/api/v1/auth/me") {
        return jsonResponse({ id: "user-1", username: "alice", tier: "free" });
      }
      if (url === "/api/v1/vault/slots" && (!init?.method || init.method === "GET")) {
        return jsonResponse({ configured: true, slots: [PIN_SLOT, PRF_SLOT_A] });
      }
      if (url === "/api/v1/vault/slots" && init?.method === "POST") {
        return jsonResponse(PRF_SLOT_B, 200);
      }
      if (url === "/api/v1/auth/passkeys") {
        return jsonResponse([]);
      }
      return jsonResponse({}, 404);
    });
    vi.stubGlobal("fetch", fetchMock);

    const mockClient = createMockWorkerClient({
      unlockAccountVault: vi.fn().mockResolvedValue({
        id: 4,
        type: "accountVaultUnlockResult",
        unlocked: true,
        deviceId: "device-uuid-2",
        kdf: "pin-argon2id-wasm",
        newPrfSlot: PRF_SLOT_B,
      }),
    });

    render(<App workerClientFactory={() => mockClient} />);

    expect(
      await screen.findByRole("button", { name: "Unlock with Passkey" }),
    ).toBeDefined();
    expect(screen.getByLabelText("Vault PIN")).toBeDefined();
    expect(
      screen.queryByRole("button", { name: "Reset Local Device Vault" }),
    ).toBeNull();

    fireEvent.change(screen.getByLabelText("Vault PIN"), {
      target: { value: "my-strong-pin" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Unlock with PIN" }));

    expect(await screen.findByText("Unlocked")).toBeDefined();
    expect(mockClient.unlockAccountVault).toHaveBeenCalledWith({
      userId: "user-1",
      slots: [PIN_SLOT, PRF_SLOT_A],
      pin: "my-strong-pin",
    });

    const slotPostCall = fetchMock.mock.calls.find(
      ([url, init]) =>
        String(url) === "/api/v1/vault/slots" &&
        (init as RequestInit | undefined)?.method === "POST",
    );
    expect(slotPostCall).toBeDefined();
  });
});
