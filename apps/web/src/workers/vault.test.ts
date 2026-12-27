import { afterEach, describe, expect, it, vi } from "vitest";
import {
  createVaultEngine,
  type VaultMetaRecord,
  type VaultStateRecord,
  type VaultStore,
} from "./vault";

function createMemoryVaultStore(): {
  store: VaultStore;
  metas: Map<string, VaultMetaRecord>;
  states: Map<string, VaultStateRecord>;
} {
  const metas = new Map<string, VaultMetaRecord>();
  const states = new Map<string, VaultStateRecord>();

  const store: VaultStore = {
    async getMeta(userId) {
      return metas.get(userId);
    },
    async putMeta(record) {
      metas.set(record.userId, record);
    },
    async getState(stateKey) {
      return states.get(stateKey);
    },
    async putState(stateKey, record) {
      states.set(stateKey, record);
    },
  };

  return { store, metas, states };
}

describe("sealed vault engine", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("initializes with WebAuthn PRF using an in-memory non-extractable key, never persists wrappingKey, zeroizes input, and rejects wrong PRF", async () => {
    const derivedKeys: CryptoKey[] = [];
    const originalDeriveKey = globalThis.crypto.subtle.deriveKey.bind(
      globalThis.crypto.subtle,
    );
    vi.spyOn(globalThis.crypto.subtle, "deriveKey").mockImplementation(
      async (...args) => {
        const key = await originalDeriveKey(...args);
        derivedKeys.push(key);
        return key;
      },
    );

    const { store, metas, states } = createMemoryVaultStore();
    const vault = createVaultEngine(store);
    const userId = "user-prf-1";
    const prfBytes = new Uint8Array(32).fill(0x42);

    const before = await vault.getVaultStatus(userId);
    expect(before).toEqual({
      initialized: false,
      unlocked: false,
      kdf: null,
      deviceId: null,
    });

    const created = await vault.unlockVault({ userId, prfBytes });
    expect(created.unlocked).toBe(true);
    expect(created.kdf).toBe("webauthn-prf");
    expect(created.deviceId.length).toBeGreaterThan(0);

    // Caller PRF bytes must be zeroized immediately after import.
    expect(Array.from(prfBytes).every((byte) => byte === 0)).toBe(true);

    // Active derived wrapping key MUST be non-extractable in worker RAM.
    expect(derivedKeys).toHaveLength(1);
    expect(derivedKeys[0].extractable).toBe(false);

    // Persisted vault_meta MUST contain ONLY non-secret KDF metadata (no wrappingKey).
    const meta = metas.get(userId);
    expect(meta).toBeDefined();
    expect(meta!.kdf).toBe("webauthn-prf");
    expect("wrappingKey" in (meta as unknown as Record<string, unknown>)).toBe(false);
    expect(Object.keys(meta!).sort()).toEqual([
      "createdAt",
      "kdf",
      "salt",
      "userId",
    ]);

    // Canary stored in vault_state must be encrypted (not plaintext magic string).
    const canaryRecord = states.get(`${userId}:canary`);
    expect(canaryRecord).toBeDefined();
    expect(canaryRecord!.iv.byteLength).toBe(12);
    const rawCiphertext = new TextDecoder("latin1").decode(canaryRecord!.ciphertext);
    expect(rawCiphertext).not.toContain("vault-canary-v1");
    expect(rawCiphertext).not.toContain(created.deviceId);

    // Snapshot writes use fresh 96-bit IVs and round-trip cleanly.
    const secretPayload = new TextEncoder().encode("mls-group-snapshot-secret");
    await vault.writeState("mls_state", secretPayload);
    const firstRecord = states.get(`${userId}:mls_state`);
    await vault.writeState("mls_state", secretPayload);
    const secondRecord = states.get(`${userId}:mls_state`);
    expect(Array.from(firstRecord!.iv)).not.toEqual(Array.from(secondRecord!.iv));
    const readBack = await vault.readState("mls_state");
    expect(new TextDecoder().decode(readBack!)).toBe("mls-group-snapshot-secret");

    const snapshotCanaryBeforeWrongPrf = Array.from(canaryRecord!.ciphertext);

    // Lock clears active session.
    vault.lockVault();
    const lockedStatus = await vault.getVaultStatus(userId);
    expect(lockedStatus).toEqual({
      initialized: true,
      unlocked: false,
      kdf: "webauthn-prf",
      deviceId: null,
    });
    await expect(vault.readState("mls_state")).rejects.toThrow("Vault is locked");

    // Wrong PRF bytes must fail without modifying stored data.
    const wrongPrf = new Uint8Array(32).fill(0x99);
    await expect(
      vault.unlockVault({ userId, prfBytes: wrongPrf }),
    ).rejects.toThrow("did not match");
    expect(Array.from(wrongPrf).every((byte) => byte === 0)).toBe(true);
    expect(Array.from(states.get(`${userId}:canary`)!.ciphertext)).toEqual(
      snapshotCanaryBeforeWrongPrf,
    );

    // Matching PRF bytes unlock the same deviceId.
    const reopened = await vault.unlockVault({
      userId,
      prfBytes: new Uint8Array(32).fill(0x42),
    });
    expect(reopened).toEqual({
      unlocked: true,
      deviceId: created.deviceId,
      kdf: "webauthn-prf",
    });

    // A failed unlock attempt for another user must clear the earlier unlocked session.
    await expect(
      vault.unlockVault({ userId: "", prfBytes: new Uint8Array(32).fill(0x11) }),
    ).rejects.toThrow("userId is required");
    expect((await vault.getVaultStatus(userId)).unlocked).toBe(false);
    await expect(vault.readState("mls_state")).rejects.toThrow("Vault is locked");
  });

  it("initializes with Local Vault PIN fallback using an in-memory non-extractable key and rejects wrong PINs", async () => {
    const derivedKeys: CryptoKey[] = [];
    const originalDeriveKey = globalThis.crypto.subtle.deriveKey.bind(
      globalThis.crypto.subtle,
    );
    vi.spyOn(globalThis.crypto.subtle, "deriveKey").mockImplementation(
      async (...args) => {
        const key = await originalDeriveKey(...args);
        derivedKeys.push(key);
        return key;
      },
    );

    const { store, metas } = createMemoryVaultStore();
    const vault = createVaultEngine(store);
    const userId = "user-pin-1";

    await expect(
      vault.unlockVault({ userId, pin: "short" }),
    ).rejects.toThrow("at least 8 characters");

    const created = await vault.unlockVault({ userId, pin: "correct-vault-pin" });
    expect(created.kdf).toBe("pin-pbkdf2-sha256");

    expect(derivedKeys).toHaveLength(1);
    expect(derivedKeys[0].extractable).toBe(false);

    const meta = metas.get(userId);
    expect(meta).toBeDefined();
    expect("wrappingKey" in (meta as unknown as Record<string, unknown>)).toBe(false);
    expect(Object.keys(meta!).sort()).toEqual([
      "createdAt",
      "iterations",
      "kdf",
      "salt",
      "userId",
    ]);
    expect(meta?.iterations).toBe(600_000);

    vault.lockVault();

    await expect(
      vault.unlockVault({ userId, pin: "wrong-vault-pin!!" }),
    ).rejects.toThrow("Incorrect Local Vault PIN");

    // Reject mode mismatch without altering vault.
    await expect(
      vault.unlockVault({ userId, prfBytes: new Uint8Array(32).fill(0x11) }),
    ).rejects.toThrow("Local Vault PIN");

    const reopened = await vault.unlockVault({ userId, pin: "correct-vault-pin" });
    expect(reopened.deviceId).toBe(created.deviceId);
    expect(reopened.kdf).toBe("pin-pbkdf2-sha256");
  });
});
