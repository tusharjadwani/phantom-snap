import { useEffect, useRef, useState } from "react";
import {
  SignedOutPanel,
  VaultLockedPanel,
  VaultUnlockedPanel,
  type AuthBusyStep,
  type AuthMode,
  type LockedVaultInfo,
  type UnlockedVaultInfo,
} from "./features/auth/AuthPanel";
import {
  DevicesAndPasskeysPanel,
  type AuthMethod,
} from "./features/auth/DevicesAndPasskeysPanel";
import {
  detectDefaultDeviceLabel,
  isInvalidStateError,
} from "./features/auth/deviceLabel";
import {
  abortPendingWebAuthn,
  createPasskeyCredential,
  getPasskeyCredential,
  INITIAL_WEBAUTHN_DIAGNOSTICS,
  WebAuthnCeremonyError,
  type WebAuthnDiagnostics,
} from "./features/auth/webauthn";
import {
  addPasskeyFinish,
  addPasskeyStart,
  ApiError,
  getMe,
  loginFinish,
  loginStart,
  logout,
  registerFinish,
  registerStart,
  type AuthUser,
} from "./lib/api";
import {
  createCryptoWorkerClient,
  type CryptoWorkerClient,
} from "./lib/workerRpc";
import type { VaultSlotSummary } from "./workers/vault";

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

type AuthSessionState =
  | { kind: "loading" }
  | { kind: "signedOut" }
  | {
      kind: "locked";
      user: AuthUser;
      vault: LockedVaultInfo;
      notice: string | null;
    }
  | {
      kind: "unlocked";
      user: AuthUser;
      vault: UnlockedVaultInfo;
      notice: string | null;
    };

export interface AppProps {
  workerClientFactory?: () => CryptoWorkerClient;
  apiBaseUrl?: string;
}

const DEFAULT_API_URL = "http://localhost:8080";

function resolveApiBaseUrl(override?: string): string {
  const configured = override ?? import.meta.env.VITE_API_URL ?? DEFAULT_API_URL;
  return configured.replace(/\/+$/, "");
}

function getErrorMessage(error: unknown, fallback: string): string {
  if (error instanceof ApiError) {
    return error.message;
  }
  if (error instanceof Error && error.message.trim().length > 0) {
    return error.message;
  }
  if (typeof error === "string" && error.trim().length > 0) {
    return error.trim();
  }
  return fallback;
}

function getAllowCredentialsCount(publicKey: Record<string, unknown>): number {
  const allow = publicKey.allowCredentials;
  return Array.isArray(allow) ? allow.length : 0;
}

function toErrorDiagnostics(
  previous: WebAuthnDiagnostics,
  error: unknown,
  fallback: string,
): WebAuthnDiagnostics {
  if (error instanceof WebAuthnCeremonyError) {
    return {
      ...previous,
      step: "error",
      prfRequested: error.prfRequested,
      prfRetriedWithoutExt: error.prfRetriedWithoutExt,
      errorName: error.errorName,
      errorMessage: error.message,
    };
  }
  if (error instanceof ApiError) {
    return {
      ...previous,
      step: "error",
      httpStatus: error.status,
      errorName: "ApiError",
      errorMessage: error.message,
    };
  }
  const message = getErrorMessage(error, fallback);
  const name =
    error instanceof Error && error.name ? error.name : "UnknownError";
  return {
    ...previous,
    step: "error",
    errorName: name,
    errorMessage: message,
  };
}

export function App({ workerClientFactory, apiBaseUrl }: AppProps) {
  const isCrossOriginIsolated = Boolean(window.crossOriginIsolated);
  const workerRef = useRef<CryptoWorkerClient | null>(null);

  const [workerState, setWorkerState] = useState<WorkerState>({
    kind: "checking",
  });
  const [apiState, setApiState] = useState<ApiState>({ kind: "idle" });
  const [authState, setAuthState] = useState<AuthSessionState>({
    kind: "loading",
  });
  const [authBusy, setAuthBusy] = useState(false);
  const [authBusyStep, setAuthBusyStep] = useState<AuthBusyStep | null>(null);
  const [authError, setAuthError] = useState<string | null>(null);
  const [diagnostics, setDiagnostics] = useState<WebAuthnDiagnostics>(
    INITIAL_WEBAUTHN_DIAGNOSTICS,
  );
  const [authMethod, setAuthMethod] = useState<AuthMethod>("session");
  const [showPasskeyPrompt, setShowPasskeyPrompt] = useState(false);
  const [promptLabel, setPromptLabel] = useState(() =>
    detectDefaultDeviceLabel(),
  );
  const [promptBusy, setPromptBusy] = useState(false);
  const [promptError, setPromptError] = useState<string | null>(null);
  const [promptNotice, setPromptNotice] = useState<string | null>(null);
  const [passkeyRefreshKey, setPasskeyRefreshKey] = useState(0);

  useEffect(() => {
    let active = true;
    let client: CryptoWorkerClient | null = null;

    const initialize = async () => {
      if (!workerClientFactory && typeof Worker === "undefined") {
        if (active) {
          setWorkerState({ kind: "error", message: "Worker API unavailable" });
        }
      } else {
        try {
          client = workerClientFactory
            ? workerClientFactory()
            : createCryptoWorkerClient();
          workerRef.current = client;

          const response = await client.ping();
          if (active) {
            setWorkerState({ kind: "connected", version: response.version });
          }
        } catch (error: unknown) {
          if (active) {
            const message = getErrorMessage(error, "Worker init failed");
            setWorkerState({ kind: "error", message });
          }
        }
      }

      try {
        const user = await getMe();
        if (!active) {
          return;
        }

        if (client) {
          try {
            const status = await client.getVaultStatus({ userId: user.id });
            if (!active) {
              return;
            }
            if (status.unlocked && status.deviceId && status.kdf) {
              setAuthState({
                kind: "unlocked",
                user,
                vault: {
                  deviceId: status.deviceId,
                  kdf: status.kdf,
                  slotCount: status.slotCount,
                  hasPrfSlot: status.hasPrfSlot,
                  hasPinSlot: status.hasPinSlot,
                  slots: status.slots,
                },
                notice: null,
              });
              return;
            }
            setAuthState({
              kind: "locked",
              user,
              vault: {
                initialized: status.initialized,
                kdf: status.kdf,
                slotCount: status.slotCount,
                hasPrfSlot: status.hasPrfSlot,
                hasPinSlot: status.hasPinSlot,
              },
              notice: null,
            });
            return;
          } catch {
            // Fall through to locked view when vault status lookup fails.
          }
        }

        setAuthState({
          kind: "locked",
          user,
          vault: {
            initialized: false,
            kdf: null,
            slotCount: 0,
            hasPrfSlot: false,
            hasPinSlot: false,
          },
          notice: null,
        });
      } catch {
        if (!active) {
          return;
        }
        // Treat unauthenticated or offline startup checks as signed out so the
        // sign-in form remains immediately usable.
        setAuthState({ kind: "signedOut" });
      }
    };

    void initialize();

    return () => {
      active = false;
      abortPendingWebAuthn();
      workerRef.current = null;
      client?.terminate();
    };
  }, [workerClientFactory]);

  async function refreshLockedVaultInfo(user: AuthUser): Promise<LockedVaultInfo> {
    const client = workerRef.current;
    if (!client) {
      return {
        initialized: false,
        kdf: null,
        slotCount: 0,
        hasPrfSlot: false,
        hasPinSlot: false,
      };
    }
    try {
      const status = await client.getVaultStatus({ userId: user.id });
      return {
        initialized: status.initialized,
        kdf: status.kdf,
        slotCount: status.slotCount,
        hasPrfSlot: status.hasPrfSlot,
        hasPinSlot: status.hasPinSlot,
      };
    } catch {
      return {
        initialized: false,
        kdf: null,
        slotCount: 0,
        hasPrfSlot: false,
        hasPinSlot: false,
      };
    }
  }

  function applyUpdatedSlotsToUnlocked(
    user: AuthUser,
    prevVault: UnlockedVaultInfo,
    slots: VaultSlotSummary[],
    notice: string | null,
  ) {
    setAuthState({
      kind: "unlocked",
      user,
      vault: {
        ...prevVault,
        slotCount: slots.length,
        hasPrfSlot: slots.some((slot) => slot.kdf === "webauthn-prf"),
        hasPinSlot: slots.some(
          (slot) =>
            slot.kdf === "pin-argon2id-wasm" ||
            slot.kdf === "pin-pbkdf2-sha256",
        ),
        slots,
      },
      notice,
    });
  }

  async function unlockWithPrfOrTransition(
    user: AuthUser,
    prfBytes: Uint8Array | null,
    credentialId: string | undefined,
    fallbackNotice: string,
    latestDiagnostics: WebAuthnDiagnostics,
  ): Promise<void> {
    const client = workerRef.current;

    if (prfBytes && client) {
      setDiagnostics({ ...latestDiagnostics, step: "vault_unlock" });
      try {
        const unlocked = await client.unlockVault({
          userId: user.id,
          prfBytes,
          ...(credentialId !== undefined ? { credentialId } : {}),
        });
        const status = await client.getVaultStatus({ userId: user.id });
        setDiagnostics({ ...latestDiagnostics, step: "done" });
        setAuthState({
          kind: "unlocked",
          user,
          vault: {
            deviceId: unlocked.deviceId,
            kdf: unlocked.kdf,
            slotCount: status.slotCount,
            hasPrfSlot: status.hasPrfSlot,
            hasPinSlot: status.hasPinSlot,
            slots: status.slots,
          },
          notice: null,
        });
        return;
      } catch (error: unknown) {
        const vault = await refreshLockedVaultInfo(user);
        const message = getErrorMessage(error, "Failed to unlock local vault.");
        setDiagnostics(
          toErrorDiagnostics(
            { ...latestDiagnostics, step: "vault_unlock" },
            error,
            message,
          ),
        );
        setAuthError(message);
        setAuthState({ kind: "locked", user, vault, notice: null });
        return;
      }
    }

    if (prfBytes) {
      prfBytes.fill(0);
    }

    const vault = await refreshLockedVaultInfo(user);
    setDiagnostics({ ...latestDiagnostics, step: "done" });
    setAuthState({
      kind: "locked",
      user,
      vault,
      notice: client ? fallbackNotice : "Crypto worker is unavailable.",
    });
  }

  async function handlePasskeyAuth(mode: AuthMode, username: string) {
    const trimmedUsername = username.trim();
    setAuthBusy(true);
    setAuthBusyStep("contacting");
    setAuthError(null);

    let currentDiagnostics: WebAuthnDiagnostics = {
      ...INITIAL_WEBAUTHN_DIAGNOSTICS,
      step: "api_start",
    };
    setDiagnostics(currentDiagnostics);

    let prfBytes: Uint8Array | null = null;

    try {
      if (mode === "register") {
        const challenge = await registerStart(trimmedUsername);
        currentDiagnostics = {
          ...currentDiagnostics,
          step: "browser_ceremony",
          allowCredentialsCount: null,
        };
        setDiagnostics(currentDiagnostics);
        setAuthBusyStep("waiting-passkey");

        const ceremony = await createPasskeyCredential(challenge.publicKey);
        prfBytes = ceremony.prfBytes;
        currentDiagnostics = {
          ...currentDiagnostics,
          step: "api_finish",
          prfRequested: ceremony.prfRequested,
          prfEnabled: ceremony.prfEnabled,
          prfOutputReceived: ceremony.prfBytes !== null,
          prfRetriedWithoutExt: ceremony.prfRetriedWithoutExt,
          returnedExtensionKeys: ceremony.returnedExtensionKeys,
        };
        setDiagnostics(currentDiagnostics);
        setAuthBusyStep("verifying");

        const user = await registerFinish(
          challenge.challenge_id,
          ceremony.credential,
        );
        setAuthMethod("passkey");
        setShowPasskeyPrompt(false);
        const transferredPrf = prfBytes;
        prfBytes = null;
        await unlockWithPrfOrTransition(
          user,
          transferredPrf,
          ceremony.credential.id,
          "Passkey registered. Unlock your vault with your passkey or create a Local Vault PIN.",
          currentDiagnostics,
        );
      } else {
        const challenge = await loginStart(trimmedUsername);
        currentDiagnostics = {
          ...currentDiagnostics,
          step: "browser_ceremony",
          allowCredentialsCount: getAllowCredentialsCount(challenge.publicKey),
        };
        setDiagnostics(currentDiagnostics);
        setAuthBusyStep("waiting-passkey");

        const ceremony = await getPasskeyCredential(challenge.publicKey);
        prfBytes = ceremony.prfBytes;
        currentDiagnostics = {
          ...currentDiagnostics,
          step: "api_finish",
          prfRequested: ceremony.prfRequested,
          prfEnabled: ceremony.prfEnabled,
          prfOutputReceived: ceremony.prfBytes !== null,
          prfRetriedWithoutExt: ceremony.prfRetriedWithoutExt,
          returnedExtensionKeys: ceremony.returnedExtensionKeys,
        };
        setDiagnostics(currentDiagnostics);
        setAuthBusyStep("verifying");

        const user = await loginFinish(
          challenge.challenge_id,
          ceremony.credential,
        );
        setAuthMethod("passkey");
        setShowPasskeyPrompt(false);
        const transferredPrf = prfBytes;
        prfBytes = null;
        await unlockWithPrfOrTransition(
          user,
          transferredPrf,
          ceremony.credential.id,
          "Your authenticator did not return a PRF key. Use a Local Vault PIN to unlock.",
          currentDiagnostics,
        );
      }
    } catch (error: unknown) {
      const fallback =
        mode === "register"
          ? "Account creation failed."
          : "Passkey sign-in failed.";
      setDiagnostics(toErrorDiagnostics(currentDiagnostics, error, fallback));
      setAuthError(getErrorMessage(error, fallback));
    } finally {
      if (prfBytes) {
        prfBytes.fill(0);
      }
      setAuthBusy(false);
      setAuthBusyStep(null);
    }
  }

  async function handleUnlockWithPasskey() {
    if (authState.kind !== "locked") {
      return;
    }

    const { user } = authState;
    setAuthBusy(true);
    setAuthBusyStep("contacting");
    setAuthError(null);

    let currentDiagnostics: WebAuthnDiagnostics = {
      ...INITIAL_WEBAUTHN_DIAGNOSTICS,
      step: "api_start",
    };
    setDiagnostics(currentDiagnostics);

    let prfBytes: Uint8Array | null = null;

    try {
      const challenge = await loginStart(user.username);
      currentDiagnostics = {
        ...currentDiagnostics,
        step: "browser_ceremony",
        allowCredentialsCount: getAllowCredentialsCount(challenge.publicKey),
      };
      setDiagnostics(currentDiagnostics);
      setAuthBusyStep("waiting-passkey");

      const ceremony = await getPasskeyCredential(challenge.publicKey);
      prfBytes = ceremony.prfBytes;
      currentDiagnostics = {
        ...currentDiagnostics,
        step: "api_finish",
        prfRequested: ceremony.prfRequested,
        prfEnabled: ceremony.prfEnabled,
        prfOutputReceived: ceremony.prfBytes !== null,
        prfRetriedWithoutExt: ceremony.prfRetriedWithoutExt,
        returnedExtensionKeys: ceremony.returnedExtensionKeys,
      };
      setDiagnostics(currentDiagnostics);
      setAuthBusyStep("verifying");

      const verifiedUser = await loginFinish(
        challenge.challenge_id,
        ceremony.credential,
      );
      setAuthMethod("passkey");
      setShowPasskeyPrompt(false);
      const transferredPrf = prfBytes;
      prfBytes = null;
      await unlockWithPrfOrTransition(
        verifiedUser,
        transferredPrf,
        ceremony.credential.id,
        "No PRF output was returned by this passkey. Use a Local Vault PIN instead.",
        currentDiagnostics,
      );
    } catch (error: unknown) {
      const fallback = "Passkey unlock failed.";
      setDiagnostics(toErrorDiagnostics(currentDiagnostics, error, fallback));
      setAuthError(getErrorMessage(error, fallback));
    } finally {
      if (prfBytes) {
        prfBytes.fill(0);
      }
      setAuthBusy(false);
      setAuthBusyStep(null);
    }
  }

  async function handleUnlockWithPin(pin: string) {
    if (authState.kind !== "locked") {
      return;
    }

    const client = workerRef.current;
    if (!client) {
      setAuthError("Crypto worker is unavailable.");
      return;
    }

    setAuthBusy(true);
    setAuthBusyStep("unlocking");
    setAuthError(null);

    try {
      const unlocked = await client.unlockVault({
        userId: authState.user.id,
        pin,
      });
      const status = await client.getVaultStatus({ userId: authState.user.id });
      setAuthState({
        kind: "unlocked",
        user: authState.user,
        vault: {
          deviceId: unlocked.deviceId,
          kdf: unlocked.kdf,
          slotCount: status.slotCount,
          hasPrfSlot: status.hasPrfSlot,
          hasPinSlot: status.hasPinSlot,
          slots: status.slots,
        },
        notice: null,
      });
    } catch (error: unknown) {
      setAuthError(getErrorMessage(error, "Failed to unlock vault with PIN."));
    } finally {
      setAuthBusy(false);
      setAuthBusyStep(null);
    }
  }

  async function handleAuthorizePasskeyForVault() {
    if (authState.kind !== "unlocked") {
      return;
    }

    const client = workerRef.current;
    if (!client) {
      setAuthError("Crypto worker is unavailable.");
      return;
    }

    const { user, vault } = authState;
    setAuthBusy(true);
    setAuthBusyStep("contacting");
    setAuthError(null);

    let prfBytes: Uint8Array | null = null;
    try {
      const challenge = await loginStart(user.username);
      setAuthBusyStep("waiting-passkey");
      const ceremony = await getPasskeyCredential(challenge.publicKey);
      prfBytes = ceremony.prfBytes;
      setAuthBusyStep("verifying");

      await loginFinish(challenge.challenge_id, ceremony.credential);
      if (!prfBytes) {
        setAuthError(
          "This passkey did not return PRF output, so it cannot be bound to the local vault.",
        );
        return;
      }

      const handedOff = prfBytes;
      prfBytes = null;
      const updated = await client.addVaultSlot({
        prfBytes: handedOff,
        credentialId: ceremony.credential.id,
      });
      applyUpdatedSlotsToUnlocked(
        user,
        vault,
        updated.slots,
        "Passkey authorized for this browser's vault.",
      );
    } catch (error: unknown) {
      setAuthError(
        getErrorMessage(error, "Failed to authorize passkey for vault."),
      );
    } finally {
      if (prfBytes) {
        prfBytes.fill(0);
      }
      setAuthBusy(false);
      setAuthBusyStep(null);
    }
  }

  async function handleSaveBackupPin(pin: string) {
    if (authState.kind !== "unlocked") {
      return;
    }

    const client = workerRef.current;
    if (!client) {
      setAuthError("Crypto worker is unavailable.");
      return;
    }

    const { user, vault } = authState;
    setAuthBusy(true);
    setAuthBusyStep("unlocking");
    setAuthError(null);

    try {
      const updated = await client.addVaultSlot({ pin });
      applyUpdatedSlotsToUnlocked(
        user,
        vault,
        updated.slots,
        "Backup Vault PIN saved for this browser.",
      );
    } catch (error: unknown) {
      setAuthError(getErrorMessage(error, "Failed to save Backup Vault PIN."));
    } finally {
      setAuthBusy(false);
      setAuthBusyStep(null);
    }
  }

  async function handleResetVault() {
    if (authState.kind !== "locked") {
      return;
    }

    const client = workerRef.current;
    if (!client) {
      setAuthError("Crypto worker is unavailable.");
      return;
    }

    const { user } = authState;
    setAuthBusy(true);
    setAuthBusyStep("locking");
    setAuthError(null);

    try {
      await client.resetVault({ userId: user.id });
      const vault = await refreshLockedVaultInfo(user);
      setAuthState({
        kind: "locked",
        user,
        vault,
        notice:
          "Local device vault cleared. Unlock with your passkey or create a new Local Vault PIN to initialize fresh device keys.",
      });
    } catch (error: unknown) {
      setAuthError(getErrorMessage(error, "Failed to reset local vault."));
    } finally {
      setAuthBusy(false);
      setAuthBusyStep(null);
    }
  }

  async function handlePasskeyAdded(payload: {
    credentialId: string;
    prfBytes: Uint8Array | null;
  }): Promise<boolean> {
    if (authState.kind !== "unlocked" || !payload.prfBytes) {
      payload.prfBytes?.fill(0);
      return false;
    }

    const client = workerRef.current;
    if (!client) {
      payload.prfBytes.fill(0);
      return false;
    }

    try {
      const updated = await client.addVaultSlot({
        prfBytes: payload.prfBytes,
        credentialId: payload.credentialId,
      });
      applyUpdatedSlotsToUnlocked(
        authState.user,
        authState.vault,
        updated.slots,
        "New passkey authorized for this browser's vault.",
      );
      return true;
    } catch {
      payload.prfBytes.fill(0);
      return false;
    }
  }

  async function handlePasskeyRemoved(credentialId: string): Promise<void> {
    if (authState.kind !== "unlocked") {
      return;
    }

    const client = workerRef.current;
    if (!client) {
      return;
    }

    try {
      const updated = await client.removeVaultSlot({ credentialId });
      applyUpdatedSlotsToUnlocked(
        authState.user,
        authState.vault,
        updated.slots,
        null,
      );
    } catch {
      // Ignore if the removed passkey wasn't bound or was the last remaining slot.
    }
  }

  async function handleLockVault() {
    if (authState.kind !== "unlocked") {
      return;
    }

    setAuthBusy(true);
    setAuthBusyStep("locking");
    setAuthError(null);

    try {
      await workerRef.current?.lockVault();
      const vault = await refreshLockedVaultInfo(authState.user);
      setAuthState({
        kind: "locked",
        user: authState.user,
        vault,
        notice: "Vault locked. Local keys cleared from worker memory.",
      });
    } catch (error: unknown) {
      setAuthError(getErrorMessage(error, "Failed to lock vault."));
    } finally {
      setAuthBusy(false);
      setAuthBusyStep(null);
    }
  }

  async function handleLogout() {
    setAuthBusy(true);
    setAuthBusyStep("logging-out");
    setAuthError(null);
    abortPendingWebAuthn();

    try {
      try {
        await workerRef.current?.lockVault();
      } catch {
        // Proceed with server-side logout even if worker lock fails.
      }
      await logout();
      setAuthMethod("session");
      setShowPasskeyPrompt(false);
      setPromptError(null);
      setPromptNotice(null);
      setAuthState({ kind: "signedOut" });
    } catch (error: unknown) {
      setAuthError(getErrorMessage(error, "Failed to log out."));
    } finally {
      setAuthBusy(false);
      setAuthBusyStep(null);
    }
  }

  async function handleSavePromptPasskey() {
    if (promptBusy) {
      return;
    }

    const trimmedLabel = promptLabel.trim();
    if (!trimmedLabel) {
      setPromptError("Please enter a label for this device.");
      return;
    }

    setPromptBusy(true);
    setPromptError(null);
    setPromptNotice(null);

    let prfBytes: Uint8Array | null = null;

    try {
      const challenge = await addPasskeyStart(trimmedLabel);
      const ceremony = await createPasskeyCredential(challenge.publicKey);
      prfBytes = ceremony.prfBytes;

      const created = await addPasskeyFinish(
        challenge.challenge_id,
        ceremony.credential,
      );
      setShowPasskeyPrompt(false);
      setAuthMethod("passkey");
      setPasskeyRefreshKey((prev) => prev + 1);
      setPromptNotice(`Passkey "${created.label}" saved for this device.`);
    } catch (err: unknown) {
      if (isInvalidStateError(err)) {
        setShowPasskeyPrompt(false);
        setPromptNotice("A passkey for this browser is already saved.");
      } else {
        setPromptError(
          getErrorMessage(err, "Failed to save passkey for this device."),
        );
      }
    } finally {
      if (prfBytes) {
        prfBytes.fill(0);
      }
      setPromptBusy(false);
    }
  }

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
      const message = getErrorMessage(error, "Network request failed");
      setApiState({ kind: "error", message });
    }
  }

  return (
    <main className="app-shell">
      <header className="app-header">
        <h1 className="app-title">PhantomSnap</h1>
        <p className="app-subtitle">
          Zero-knowledge, passkey-authenticated ephemeral messaging
        </p>
      </header>

      {authState.kind === "loading" && (
        <section className="panel" aria-label="Restoring session">
          <p className="panel-subtitle">Checking session…</p>
        </section>
      )}

      {authState.kind === "signedOut" && (
        <SignedOutPanel
          busy={authBusy}
          busyStep={authBusyStep}
          error={authError}
          diagnostics={diagnostics}
          onModeChange={() => {
            abortPendingWebAuthn();
            setAuthError(null);
          }}
          onSubmitPasskey={handlePasskeyAuth}
          onLinked={(user) => {
            void (async () => {
              const vault = await refreshLockedVaultInfo(user);
              setAuthError(null);
              setAuthMethod("device-link");
              setPromptLabel(detectDefaultDeviceLabel());
              setPromptError(null);
              setPromptNotice(null);
              setShowPasskeyPrompt(true);
              setAuthState({
                kind: "locked",
                user,
                vault,
                notice:
                  "Device linked. Save a passkey for this browser or unlock your local vault.",
              });
            })();
          }}
        />
      )}

      {(authState.kind === "locked" || authState.kind === "unlocked") &&
        promptNotice && (
          <p className="api-status api-status-ok" role="status">
            {promptNotice}
          </p>
        )}

      {(authState.kind === "locked" || authState.kind === "unlocked") &&
        showPasskeyPrompt && (
          <section
            className="panel prompt-panel"
            aria-label="Save a passkey for this device"
          >
            <div className="panel-header">
              <div>
                <h2 className="panel-title">Save a Passkey for This Device?</h2>
                <p className="panel-subtitle">
                  Sign in faster next time without linking another device.
                </p>
              </div>
            </div>

            <div className="auth-form">
              <label className="field-label" htmlFor="prompt-passkey-label">
                Device Label
              </label>
              <input
                id="prompt-passkey-label"
                type="text"
                className="text-input"
                maxLength={48}
                value={promptLabel}
                onChange={(event) => setPromptLabel(event.target.value)}
                disabled={promptBusy}
                required
              />
            </div>

            {promptError && (
              <p className="form-error" role="alert">
                {promptError}
              </p>
            )}

            <div className="button-row">
              <button
                type="button"
                className="primary-button"
                onClick={() => void handleSavePromptPasskey()}
                disabled={promptBusy || promptLabel.trim().length === 0}
                aria-busy={promptBusy}
              >
                {promptBusy ? "Saving Passkey…" : "Yes, Save Passkey"}
              </button>
              <button
                type="button"
                className="ghost-button"
                onClick={() => {
                  setShowPasskeyPrompt(false);
                  setPromptError(null);
                }}
                disabled={promptBusy}
              >
                Not Now
              </button>
            </div>
          </section>
        )}

      {authState.kind === "locked" && (
        <>
          <VaultLockedPanel
            user={authState.user}
            vaultInfo={authState.vault}
            busy={authBusy}
            busyStep={authBusyStep}
            error={authError}
            notice={authState.notice}
            diagnostics={diagnostics}
            onUnlockWithPasskey={handleUnlockWithPasskey}
            onUnlockWithPin={handleUnlockWithPin}
            onResetVault={handleResetVault}
            onLogout={handleLogout}
          />
          <DevicesAndPasskeysPanel
            authMethod={authMethod}
            refreshKey={passkeyRefreshKey}
            vaultUnlocked={false}
          />
        </>
      )}

      {authState.kind === "unlocked" && (
        <>
          <VaultUnlockedPanel
            user={authState.user}
            vault={authState.vault}
            busy={authBusy}
            error={authError}
            notice={authState.notice}
            onAuthorizePasskey={handleAuthorizePasskeyForVault}
            onSaveBackupPin={handleSaveBackupPin}
            onLockVault={handleLockVault}
            onLogout={handleLogout}
          />
          <DevicesAndPasskeysPanel
            authMethod={authMethod}
            refreshKey={passkeyRefreshKey}
            vaultUnlocked
            onPasskeyAdded={handlePasskeyAdded}
            onPasskeyRemoved={handlePasskeyRemoved}
          />
        </>
      )}

      <footer className="perimeter-bar" aria-label="Security perimeter status">
        <div className="perimeter-items">
          <div className="perimeter-item">
            <span className="status-label">Cross-Origin Isolation</span>
            <span
              className={
                isCrossOriginIsolated ? "badge badge-ok" : "badge badge-warn"
              }
            >
              {isCrossOriginIsolated ? "Isolated" : "Not isolated"}
            </span>
          </div>

          <div className="perimeter-item">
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
        </div>

        <div className="perimeter-actions" aria-label="API health check">
          <button
            type="button"
            className="ghost-button"
            onClick={() => void handleCheckApiHealth()}
            disabled={apiState.kind === "checking"}
            aria-busy={apiState.kind === "checking"}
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
        </div>
      </footer>
    </main>
  );
}
