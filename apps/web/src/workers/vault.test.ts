import { describe, expect, it } from "vitest";
import {
  createVaultEngine,
  type Argon2idKdfAdapter,
  type VaultStateRecord,
  type VaultStore,
} from "./vault";

function createMemoryVaultStore(): {
  store: VaultStore;
  state: Map<string, VaultStateRecord>;
} {
  const state = new Map<string, VaultStateRecord>();

  const store: VaultStore = {
    async getState(stateKey: string): Promise<VaultStateRecord | undefined> {
      return state.get(stateKey);
    },
    async putState(stateKey: string, record: VaultStateRecord): Promise<void> {
      state.set(stateKey, record);
    },
  };

  return { store, state };
}

/** Deterministic SHA-256 test stand-in for the Argon2id WASM adapter. */
const testArgon2idAdapter: Argon2idKdfAdapter = async (password, salt) => {
  const combined = new Uint8Array(password.byteLength + salt.byteLength);
  combined.set(password, 0);
  combined.set(salt, password.byteLength);
  const digest = await crypto.subtle.digest("SHA-256", combined);
  combined.fill(0);
  return new Uint8Array(digest);
};

function makePrfBytes(fillByte: number): Uint8Array {
  return new Uint8Array(32).fill(fillByte);
}

describe("account-wide zero-knowledge vault engine", () => {
  it("setupAccountVault creates mandatory PIN slot + optional PRF slot wrapping the same AMK and persists no CryptoKey/raw AMK", async () => {
    const device1 = createMemoryVaultStore();
    const engine1 = createVaultEngine(device1.store, {
      deriveArgon2idKey: testArgon2idAdapter,
    });

    const prfA = makePrfBytes(0xaa);
    const setup = await engine1.setupAccountVault({
      userId: "user-alice",
      pin: "correct horse battery",
      prfBytes: prfA,
      credentialId: "cred-a",
    });

    // Caller PRF buffer must be zeroized immediately.
    expect(prfA.every((byte) => byte === 0)).toBe(true);
    expect(setup.slotsToUpload).toHaveLength(2);
    expect(setup.kdf).toBe("webauthn-prf");

    const pinSlot = setup.slotsToUpload.find(
      (slot) => slot.kdf === "pin-argon2id-wasm",
    );
    const prfSlot = setup.slotsToUpload.find(
      (slot) => slot.kdf === "webauthn-prf",
    );
    expect(pinSlot).toBeDefined();
    expect(prfSlot).toBeDefined();
    expect(pinSlot?.credential_id).toBeNull();
    expect(prfSlot?.credential_id).toBe("cred-a");

    // Verify IndexedDB stores only version 2 encrypted state records (no CryptoKey handles or raw AMK).
    expect(device1.state.size).toBe(1);
    const storedCanary = device1.state.get("user-alice:canary");
    expect(storedCanary?.version).toBe(2);
    expect(Object.keys(storedCanary ?? {}).sort()).toEqual([
      "ciphertext",
      "iv",
      "version",
    ]);

    // Write encrypted MLS state on device 1.
    const secretPayload = new TextEncoder().encode("device-1-mls-snapshot");
    await engine1.writeState("mls_state", secretPayload);

    // Re-unlock on device 1 with PIN and verify same deviceId and encrypted state.
    engine1.lockVault();
    const pinUnlock = await engine1.unlockAccountVault({
      userId: "user-alice",
      slots: setup.slotsToUpload,
      pin: "correct horse battery",
    });
    expect(pinUnlock.unlocked).toBe(true);
    if (pinUnlock.unlocked) {
      expect(pinUnlock.deviceId).toBe(setup.deviceId);
      expect(pinUnlock.kdf).toBe("pin-argon2id-wasm");
      expect(pinUnlock.newPrfSlot).toBeNull();
    }

    const readBack = await engine1.readState("mls_state");
    expect(new TextDecoder().decode(readBack!)).toBe("device-1-mls-snapshot");
  });

  it("supports multi-device unlock with an empty IndexedDB and initializes a fresh deviceId cleanly", async () => {
    const device1 = createMemoryVaultStore();
    const engine1 = createVaultEngine(device1.store, {
      deriveArgon2idKey: testArgon2idAdapter,
    });

    const setup = await engine1.setupAccountVault({
      userId: "user-alice",
      pin: "shared-account-pin-1",
      prfBytes: makePrfBytes(0x11),
      credentialId: "cred-a",
    });

    // Device 2 starts with a completely empty IndexedDB and receives only server slots.
    const device2 = createMemoryVaultStore();
    const engine2 = createVaultEngine(device2.store, {
      deriveArgon2idKey: testArgon2idAdapter,
    });

    const unlockByPin = await engine2.unlockAccountVault({
      userId: "user-alice",
      slots: setup.slotsToUpload,
      pin: "shared-account-pin-1",
    });
    expect(unlockByPin.unlocked).toBe(true);
    if (unlockByPin.unlocked) {
      expect(unlockByPin.deviceId).not.toBe(setup.deviceId);
      expect(unlockByPin.kdf).toBe("pin-argon2id-wasm");
    }

    // Device 3 also starts empty and unlocks directly via synced PRF.
    const device3 = createMemoryVaultStore();
    const engine3 = createVaultEngine(device3.store, {
      deriveArgon2idKey: testArgon2idAdapter,
    });

    const unlockByPrf = await engine3.unlockAccountVault({
      userId: "user-alice",
      slots: setup.slotsToUpload,
      prfBytes: makePrfBytes(0x11),
      credentialId: "cred-a",
    });
    expect(unlockByPrf.unlocked).toBe(true);
    if (unlockByPrf.unlocked) {
      expect(unlockByPrf.deviceId).not.toBe(setup.deviceId);
      expect(unlockByPrf.kdf).toBe("webauthn-prf");
      expect(unlockByPrf.newPrfSlot).toBeNull();
    }
  });

  it("auto-binds Passkey B on first PIN unlock so Passkey B works directly after Passkey A is deleted", async () => {
    const store1 = createMemoryVaultStore();
    const engine = createVaultEngine(store1.store, {
      deriveArgon2idKey: testArgon2idAdapter,
    });

    const setup = await engine.setupAccountVault({
      userId: "user-alice",
      pin: "common-vault-pin",
      prfBytes: makePrfBytes(0xaa),
      credentialId: "cred-a",
    });
    engine.lockVault();

    // Passkey B signs in (not yet bound to any slot).
    const prfBAttempt = makePrfBytes(0xbb);
    const firstAttempt = await engine.unlockAccountVault({
      userId: "user-alice",
      slots: setup.slotsToUpload,
      prfBytes: prfBAttempt,
      credentialId: "cred-b",
    });
    expect(prfBAttempt.every((byte) => byte === 0)).toBe(true);
    expect(firstAttempt).toEqual({
      unlocked: false,
      needsPinToBindPasskey: true,
    });

    // User enters common PIN once -> vault unlocks and returns newPrfSlot for Passkey B.
    const pinUnlock = await engine.unlockAccountVault({
      userId: "user-alice",
      slots: setup.slotsToUpload,
      pin: "common-vault-pin",
    });
    expect(pinUnlock.unlocked).toBe(true);
    if (!pinUnlock.unlocked) {
      throw new Error("expected unlock");
    }
    expect(pinUnlock.newPrfSlot).not.toBeNull();
    expect(pinUnlock.newPrfSlot?.credential_id).toBe("cred-b");
    expect(pinUnlock.newPrfSlot?.kdf).toBe("webauthn-prf");

    // Simulate server deleting Passkey A's slot and keeping PIN + Passkey B.
    const updatedSlots = [
      ...setup.slotsToUpload.filter((slot) => slot.credential_id !== "cred-a"),
      pinUnlock.newPrfSlot!,
    ];

    engine.lockVault();

    // Passkey B now unlocks directly in 1 tap with zero PIN prompt!
    const directUnlockB = await engine.unlockAccountVault({
      userId: "user-alice",
      slots: updatedSlots,
      prfBytes: makePrfBytes(0xbb),
      credentialId: "cred-b",
    });
    expect(directUnlockB.unlocked).toBe(true);
    if (directUnlockB.unlocked) {
      expect(directUnlockB.kdf).toBe("webauthn-prf");
      expect(directUnlockB.deviceId).toBe(setup.deviceId);
      expect(directUnlockB.newPrfSlot).toBeNull();
    }
  });
});
