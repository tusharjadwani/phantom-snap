import { afterEach, describe, expect, it, vi } from "vitest";
import {
  createVaultEngine,
  type VaultMetaRecord,
  type VaultMetaV1,
  type VaultMetaV2,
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
    async deleteMeta(userId) {
      metas.delete(userId);
    },
    async getState(stateKey) {
      return states.get(stateKey);
    },
    async putState(stateKey, record) {
      states.set(stateKey, record);
    },
    async deleteStatePrefix(prefix) {
      for (const key of Array.from(states.keys())) {
        if (key.startsWith(prefix)) {
          states.delete(key);
        }
      }
    },
  };

  return { store, metas, states };
}

function createTestArgon2idAdapter() {
  const lastDerivedRef: { bytes: Uint8Array | null } = { bytes: null };
  const adapter = vi.fn(async (password: Uint8Array, salt: Uint8Array) => {
    const material = new Uint8Array(password.byteLength + salt.byteLength);
    material.set(password, 0);
    material.set(salt, password.byteLength);
    const digest = await globalThis.crypto.subtle.digest("SHA-256", material);
    const out = new Uint8Array(digest);
    lastDerivedRef.bytes = out;
    return out;
  });
  return { adapter, lastDerivedRef };
}

describe("sealed vault engine (v2 multi-slot envelope)", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("initializes v2 vault with WebAuthn PRF wrapping a random non-extractable VMK, never persists CryptoKey/raw VMK, zeroizes input, and rejects wrong PRF", async () => {
    const derivedKeys: CryptoKey[] = [];
    const importedVmkKeys: CryptoKey[] = [];
    const originalDeriveKey = globalThis.crypto.subtle.deriveKey.bind(
      globalThis.crypto.subtle,
    );
    const originalImportKey = globalThis.crypto.subtle.importKey.bind(
      globalThis.crypto.subtle,
    );

    vi.spyOn(globalThis.crypto.subtle, "deriveKey").mockImplementation(
      async (...args) => {
        const key = await originalDeriveKey(...args);
        derivedKeys.push(key);
        return key;
      },
    );
    vi.spyOn(globalThis.crypto.subtle, "importKey").mockImplementation(
      async (...args) => {
        const key = await originalImportKey(
          ...(args as Parameters<typeof originalImportKey>),
        );
        if (
          args[0] === "raw" &&
          typeof args[2] === "object" &&
          args[2] !== null &&
          "name" in args[2] &&
          args[2].name === "AES-GCM"
        ) {
          importedVmkKeys.push(key);
        }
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
      slotCount: 0,
      hasPrfSlot: false,
      hasPinSlot: false,
      slots: [],
    });

    const created = await vault.unlockVault({
      userId,
      prfBytes,
      credentialId: "cred-a",
    });
    expect(created.unlocked).toBe(true);
    expect(created.kdf).toBe("webauthn-prf");
    expect(created.deviceId.length).toBeGreaterThan(0);

    // Caller PRF bytes must be zeroized immediately after import.
    expect(Array.from(prfBytes).every((byte) => byte === 0)).toBe(true);

    // Both KEK and VMK MUST be non-extractable in worker RAM.
    expect(derivedKeys).toHaveLength(1);
    expect(derivedKeys[0].extractable).toBe(false);
    expect(importedVmkKeys).toHaveLength(1);
    expect(importedVmkKeys[0].extractable).toBe(false);

    // Persisted vault_meta MUST be v2 with ONLY non-secret slot metadata + wrappedKey.
    const meta = metas.get(userId) as VaultMetaV2;
    expect(meta).toBeDefined();
    expect(meta.version).toBe(2);
    expect(Object.keys(meta).sort()).toEqual([
      "createdAt",
      "slots",
      "userId",
      "version",
    ]);
    expect(meta.slots).toHaveLength(1);
    expect(meta.slots[0].kdf).toBe("webauthn-prf");
    expect(meta.slots[0].credentialId).toBe("cred-a");
    expect("wrappingKey" in (meta as unknown as Record<string, unknown>)).toBe(false);
    expect("vaultKey" in (meta as unknown as Record<string, unknown>)).toBe(false);
    expect("rawVmk" in (meta as unknown as Record<string, unknown>)).toBe(false);
    expect(meta.slots[0].wrappedKey.byteLength).toBeGreaterThan(32);

    // Canary stored in vault_state must be encrypted (not plaintext magic string).
    const canaryRecord = states.get(`${userId}:canary`);
    expect(canaryRecord).toBeDefined();
    expect(canaryRecord!.iv.byteLength).toBe(12);
    const rawCiphertext = new TextDecoder("latin1").decode(
      canaryRecord!.ciphertext,
    );
    expect(rawCiphertext).not.toContain("vault-canary-v1");
    expect(rawCiphertext).not.toContain(created.deviceId);

    // Snapshot writes use fresh 96-bit IVs and round-trip cleanly.
    const secretPayload = new TextEncoder().encode("mls-group-snapshot-secret");
    await vault.writeState("mls_state", secretPayload);
    const firstRecord = states.get(`${userId}:mls_state`);
    await vault.writeState("mls_state", secretPayload);
    const secondRecord = states.get(`${userId}:mls_state`);
    expect(Array.from(firstRecord!.iv)).not.toEqual(
      Array.from(secondRecord!.iv),
    );
    const readBack = await vault.readState("mls_state");
    expect(new TextDecoder().decode(readBack!)).toBe(
      "mls-group-snapshot-secret",
    );

    const snapshotCanaryBeforeWrongPrf = Array.from(canaryRecord!.ciphertext);

    // Lock clears active session.
    vault.lockVault();
    const lockedStatus = await vault.getVaultStatus(userId);
    expect(lockedStatus.initialized).toBe(true);
    expect(lockedStatus.unlocked).toBe(false);
    expect(lockedStatus.kdf).toBe("webauthn-prf");
    expect(lockedStatus.deviceId).toBeNull();
    expect(lockedStatus.slotCount).toBe(1);
    expect(lockedStatus.hasPrfSlot).toBe(true);
    expect(lockedStatus.hasPinSlot).toBe(false);
    expect(lockedStatus.slots).toHaveLength(1);
    expect("salt" in lockedStatus.slots[0]).toBe(false);
    expect("iv" in lockedStatus.slots[0]).toBe(false);
    expect("wrappedKey" in lockedStatus.slots[0]).toBe(false);
    await expect(vault.readState("mls_state")).rejects.toThrow(
      "Vault is locked",
    );

    // Wrong PRF bytes must fail without modifying stored data.
    const wrongPrf = new Uint8Array(32).fill(0x99);
    await expect(
      vault.unlockVault({ userId, prfBytes: wrongPrf, credentialId: "cred-a" }),
    ).rejects.toThrow("did not match");
    expect(Array.from(wrongPrf).every((byte) => byte === 0)).toBe(true);
    expect(Array.from(states.get(`${userId}:canary`)!.ciphertext)).toEqual(
      snapshotCanaryBeforeWrongPrf,
    );

    // Matching PRF bytes unlock the same deviceId.
    const reopened = await vault.unlockVault({
      userId,
      prfBytes: new Uint8Array(32).fill(0x42),
      credentialId: "cred-a",
    });
    expect(reopened).toEqual({
      unlocked: true,
      deviceId: created.deviceId,
      kdf: "webauthn-prf",
    });

    // A failed unlock attempt for another user must clear the earlier unlocked session.
    await expect(
      vault.unlockVault({
        userId: "",
        prfBytes: new Uint8Array(32).fill(0x11),
      }),
    ).rejects.toThrow("userId is required");
    expect((await vault.getVaultStatus(userId)).unlocked).toBe(false);
    await expect(vault.readState("mls_state")).rejects.toThrow(
      "Vault is locked",
    );
  });

  it("supports multi-slot passkey rotation (Passkey A -> add Passkey B + Backup PIN -> remove Passkey A) and refuses removing the last slot", async () => {
    const { store } = createMemoryVaultStore();
    const { adapter } = createTestArgon2idAdapter();
    const vault = createVaultEngine(store, { deriveArgon2idKey: adapter });
    const userId = "user-multi-slot";

    const created = await vault.unlockVault({
      userId,
      prfBytes: new Uint8Array(32).fill(0xaa),
      credentialId: "cred-a",
    });
    await vault.writeState(
      "mls_state",
      new TextEncoder().encode("persistent-mls-identity-v2"),
    );

    // Cannot remove the only slot.
    await expect(
      vault.removeVaultSlot({ credentialId: "cred-a" }),
    ).rejects.toThrow("Cannot remove the last vault unlock method");

    // Add Passkey B.
    const prfB = new Uint8Array(32).fill(0xbb);
    const afterB = await vault.addVaultSlot({
      prfBytes: prfB,
      credentialId: "cred-b",
    });
    expect(Array.from(prfB).every((byte) => byte === 0)).toBe(true);
    expect(afterB).toHaveLength(2);
    expect(afterB.every((s) => !("wrappedKey" in s) && !("salt" in s))).toBe(
      true,
    );

    // Add Backup PIN.
    const afterPin = await vault.addVaultSlot({ pin: "backup-vault-pin-1" });
    expect(afterPin).toHaveLength(3);

    // Deduplicate Backup PIN when updated.
    const afterPinUpdate = await vault.addVaultSlot({
      pin: "backup-vault-pin-2",
    });
    expect(afterPinUpdate).toHaveLength(3);

    // Remove Passkey A.
    const afterRemoveA = await vault.removeVaultSlot({
      credentialId: "cred-a",
    });
    expect(afterRemoveA).toHaveLength(2);
    expect(afterRemoveA.some((s) => s.credentialId === "cred-a")).toBe(false);

    vault.lockVault();

    // Passkey A must no longer unlock the vault.
    await expect(
      vault.unlockVault({
        userId,
        prfBytes: new Uint8Array(32).fill(0xaa),
        credentialId: "cred-a",
      }),
    ).rejects.toThrow("did not match");

    // Passkey B recovers exact same deviceId and mls_state.
    const viaB = await vault.unlockVault({
      userId,
      prfBytes: new Uint8Array(32).fill(0xbb),
      credentialId: "cred-b",
    });
    expect(viaB).toEqual({
      unlocked: true,
      deviceId: created.deviceId,
      kdf: "webauthn-prf",
    });
    expect(new TextDecoder().decode((await vault.readState("mls_state"))!)).toBe(
      "persistent-mls-identity-v2",
    );

    vault.lockVault();

    // Old backup PIN fails; updated backup PIN unlocks exact same deviceId and mls_state.
    await expect(
      vault.unlockVault({ userId, pin: "backup-vault-pin-1" }),
    ).rejects.toThrow("Incorrect Local Vault PIN");

    const viaPin = await vault.unlockVault({
      userId,
      pin: "backup-vault-pin-2",
    });
    expect(viaPin).toEqual({
      unlocked: true,
      deviceId: created.deviceId,
      kdf: "pin-argon2id-wasm",
    });
    expect(new TextDecoder().decode((await vault.readState("mls_state"))!)).toBe(
      "persistent-mls-identity-v2",
    );
  });

  it("transparently migrates a legacy v1 vault (preserving deviceId and mls_state) to v2 on unlock", async () => {
    const { store, metas, states } = createMemoryVaultStore();
    const userId = "user-legacy-v1";
    const legacySalt = new Uint8Array(new ArrayBuffer(16));
    legacySalt.fill(0x33);
    const createdAt = "2026-12-01T00:00:00.000Z";
    const deviceId = "legacy-device-uuid-9999";

    // Derive legacy v1 PRF key manually.
    const prfRaw = new Uint8Array(new ArrayBuffer(32));
    prfRaw.fill(0x55);
    const hkdfKey = await globalThis.crypto.subtle.importKey(
      "raw",
      prfRaw,
      "HKDF",
      false,
      ["deriveKey"],
    );
    const legacyKek = await globalThis.crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: legacySalt,
        info: new TextEncoder().encode("phantom-snap-vault-wrap-v1"),
      },
      hkdfKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );

    const canaryKey = `${userId}:canary`;
    const mlsKey = `${userId}:mls_state`;
    const canaryIv = new Uint8Array(new ArrayBuffer(12));
    canaryIv.fill(1);
    const mlsIv = new Uint8Array(new ArrayBuffer(12));
    mlsIv.fill(2);

    const canaryCt = await globalThis.crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: canaryIv,
        additionalData: new TextEncoder().encode(
          `${userId}:webauthn-prf:${canaryKey}`,
        ),
      },
      legacyKek,
      new TextEncoder().encode(
        JSON.stringify({
          magic: "vault-canary-v1",
          userId,
          deviceId,
          createdAt,
        }),
      ),
    );
    const mlsCt = await globalThis.crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: mlsIv,
        additionalData: new TextEncoder().encode(
          `${userId}:webauthn-prf:${mlsKey}`,
        ),
      },
      legacyKek,
      new TextEncoder().encode("legacy-mls-snapshot-bytes"),
    );

    const legacyMeta: VaultMetaV1 = {
      userId,
      kdf: "webauthn-prf",
      salt: legacySalt,
      createdAt,
    };
    metas.set(userId, legacyMeta);
    states.set(canaryKey, {
      version: 1,
      iv: canaryIv,
      ciphertext: new Uint8Array(canaryCt),
    });
    states.set(mlsKey, {
      version: 1,
      iv: mlsIv,
      ciphertext: new Uint8Array(mlsCt),
    });

    const vault = createVaultEngine(store);
    const unlocked = await vault.unlockVault({
      userId,
      prfBytes: new Uint8Array(32).fill(0x55),
      credentialId: "legacy-cred-1",
    });

    expect(unlocked).toEqual({
      unlocked: true,
      deviceId,
      kdf: "webauthn-prf",
    });

    // Meta is now v2 with the credentialId recorded on slot 0.
    const migratedMeta = metas.get(userId) as VaultMetaV2;
    expect(migratedMeta.version).toBe(2);
    expect(migratedMeta.slots).toHaveLength(1);
    expect(migratedMeta.slots[0].credentialId).toBe("legacy-cred-1");

    // Migrated MLS state is intact and readable under the new VMK.
    const mlsBytes = await vault.readState("mls_state");
    expect(new TextDecoder().decode(mlsBytes!)).toBe(
      "legacy-mls-snapshot-bytes",
    );

    // Can now add a backup PIN slot on the migrated vault.
    await vault.addVaultSlot({ pin: "post-migration-pin" });
    vault.lockVault();
    const viaPin = await vault.unlockVault({
      userId,
      pin: "post-migration-pin",
    });
    expect(viaPin.deviceId).toBe(deviceId);
  });

  it("resets local vault cleanly by wiping vault_meta and all userId-prefixed vault_state entries", async () => {
    const { store, metas, states } = createMemoryVaultStore();
    const vault = createVaultEngine(store);
    const userA = "user-reset-a";
    const userB = "user-reset-b";

    await vault.unlockVault({ userId: userA, pin: "pin-for-user-a" });
    await vault.writeState(
      "mls_state",
      new TextEncoder().encode("user-a-mls"),
    );

    await vault.unlockVault({ userId: userB, pin: "pin-for-user-b" });
    await vault.writeState(
      "mls_state",
      new TextEncoder().encode("user-b-mls"),
    );

    await vault.resetVault(userA);

    expect(metas.has(userA)).toBe(false);
    expect(states.has(`${userA}:canary`)).toBe(false);
    expect(states.has(`${userA}:mls_state`)).toBe(false);

    // Other user's vault data MUST remain untouched.
    expect(metas.has(userB)).toBe(true);
    expect(states.has(`${userB}:canary`)).toBe(true);
    expect(states.has(`${userB}:mls_state`)).toBe(true);

    const statusA = await vault.getVaultStatus(userA);
    expect(statusA).toEqual({
      initialized: false,
      unlocked: false,
      kdf: null,
      deviceId: null,
      slotCount: 0,
      hasPrfSlot: false,
      hasPinSlot: false,
      slots: [],
    });
  });

  it("initializes new PIN vaults with pin-argon2id-wasm when adapter is provided, zeroizes derived bytes, rejects wrong PIN, and keeps legacy pin-pbkdf2-sha256 unlockable", async () => {
    const { adapter, lastDerivedRef } = createTestArgon2idAdapter();
    const { store, metas } = createMemoryVaultStore();
    const vault = createVaultEngine(store, { deriveArgon2idKey: adapter });
    const userId = "user-argon2-1";

    await expect(
      vault.unlockVault({ userId, pin: "short" }),
    ).rejects.toThrow("at least 8 characters");

    const created = await vault.unlockVault({
      userId,
      pin: "correct-argon2-pin",
    });
    expect(created.kdf).toBe("pin-argon2id-wasm");
    expect(adapter).toHaveBeenCalledTimes(1);
    expect(lastDerivedRef.bytes).not.toBeNull();
    expect(Array.from(lastDerivedRef.bytes!).every((b) => b === 0)).toBe(true);

    const meta = metas.get(userId) as VaultMetaV2;
    expect(meta.version).toBe(2);
    expect(meta.slots[0].kdf).toBe("pin-argon2id-wasm");
    expect(meta.slots[0].iterations).toBeUndefined();

    vault.lockVault();

    await expect(
      vault.unlockVault({ userId, pin: "wrong-argon2-pin!!" }),
    ).rejects.toThrow("Incorrect Local Vault PIN");

    // Mode mismatch rejected without altering vault.
    await expect(
      vault.unlockVault({
        userId,
        prfBytes: new Uint8Array(32).fill(0x22),
      }),
    ).rejects.toThrow("Local Vault PIN");

    const reopened = await vault.unlockVault({
      userId,
      pin: "correct-argon2-pin",
    });
    expect(reopened).toEqual({
      unlocked: true,
      deviceId: created.deviceId,
      kdf: "pin-argon2id-wasm",
    });

    // Legacy PBKDF2-SHA256 vault created without adapter must still unlock.
    const legacyStore = createMemoryVaultStore();
    const legacyUserId = "user-legacy-pbkdf2";
    const legacyEngine = createVaultEngine(legacyStore.store);
    const legacyCreated = await legacyEngine.unlockVault({
      userId: legacyUserId,
      pin: "legacy-pin-secret",
    });
    expect(legacyCreated.kdf).toBe("pin-pbkdf2-sha256");

    const upgradedEngine = createVaultEngine(legacyStore.store, {
      deriveArgon2idKey: adapter,
    });
    const legacyReopened = await upgradedEngine.unlockVault({
      userId: legacyUserId,
      pin: "legacy-pin-secret",
    });
    expect(legacyReopened).toEqual({
      unlocked: true,
      deviceId: legacyCreated.deviceId,
      kdf: "pin-pbkdf2-sha256",
    });
  });
});
