import { useEffect, useRef, useState } from "react";
import {
  SignedOutPanel,
  VaultLockedPanel,
  VaultSetupPanel,
  VaultUnlockedPanel,
  type AuthBusyStep,
  type AuthMode,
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
  getVaultSlots,
  initVault,
  loginFinish,
  loginStart,
  logout,
  registerFinish,
  registerStart,
  upsertVaultSlot,
  type AuthUser,
} from "./lib/api";
import {
  createCryptoWorkerClient,
  type CryptoWorkerClient,
} from "./lib/workerRpc";
import type { VaultKeySlotDto } from "./workers/vault";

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
      kind: "setup";
      user: AuthUser;
      notice: string | null;
    }
  | {
      kind: "locked";
      user: AuthUser;
      slots: VaultKeySlotDto[];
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
const PIN_BIND_NOTICE =
  "Enter your Vault PIN once to link this passkey — next time it will unlock automatically.";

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

function mergeSlot(
  slots: VaultKeySlotDto[],
  savedSlot: VaultKeySlotDto,
): VaultKeySlotDto[] {
  const filtered = slots.filter(
    (slot) =>
      slot.slot_id !== savedSlot.slot_id &&
      !(
        savedSlot.credential_id !== null &&
        slot.credential_id === savedSlot.credential_id
      ),
  );
  return [...filtered, savedSlot];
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
  const [pinFocusTrigger, setPinFocusTrigger] = useState(0);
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

        const vaultResp = await getVaultSlots();
        if (!active) {
          return;
        }

        if (!vaultResp.configured) {
          setAuthState({
            kind: "setup",
            user,
            notice: null,
          });
          return;
        }

        setAuthState({
          kind: "locked",
          user,
          slots: vaultResp.slots,
          notice: null,
        });
      } catch {
        if (!active) {
          return;
        }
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

  async function resolveAuthenticatedVault(
    user: AuthUser,
    prfBytes: Uint8Array | null,
    credentialId: string | undefined,
    latestDiagnostics: WebAuthnDiagnostics,
  ): Promise<void> {
    const client = workerRef.current;

    const vaultResp = await getVaultSlots();
    if (!vaultResp.configured) {
      if (prfBytes && client && credentialId) {
        try {
          await client.cachePendingRegistrationPrf({
            userId: user.id,
            credentialId,
            prfBytes,
          });
        } catch {
          prfBytes.fill(0);
        }
      } else if (prfBytes) {
        prfBytes.fill(0);
      }
      setDiagnostics({ ...latestDiagnostics, step: "done" });
      setAuthState({ kind: "setup", user, notice: null });
      return;
    }

    if (prfBytes && client) {
      setDiagnostics({ ...latestDiagnostics, step: "vault_unlock" });
      try {
        const result = await client.unlockAccountVault({
          userId: user.id,
          slots: vaultResp.slots,
          prfBytes,
          ...(credentialId !== undefined ? { credentialId } : {}),
        });
        setDiagnostics({ ...latestDiagnostics, step: "done" });
        if (result.unlocked && result.deviceId && result.kdf) {
          setAuthState({
            kind: "unlocked",
            user,
            vault: {
              deviceId: result.deviceId,
              kdf: result.kdf,
              slots: vaultResp.slots,
            },
            notice: null,
          });
          return;
        }

        setPinFocusTrigger((prev) => prev + 1);
        setAuthState({
          kind: "locked",
          user,
          slots: vaultResp.slots,
          notice: PIN_BIND_NOTICE,
        });
        return;
      } catch (error: unknown) {
        const message = getErrorMessage(error, "Failed to unlock vault.");
        setDiagnostics(
          toErrorDiagnostics(
            { ...latestDiagnostics, step: "vault_unlock" },
            error,
            message,
          ),
        );
        setAuthError(message);
        setAuthState({
          kind: "locked",
          user,
          slots: vaultResp.slots,
          notice: null,
        });
        return;
      }
    }

    if (prfBytes) {
      prfBytes.fill(0);
    }

    setDiagnostics({ ...latestDiagnostics, step: "done" });
    setPinFocusTrigger((prev) => prev + 1);
    setAuthState({
      kind: "locked",
      user,
      slots: vaultResp.slots,
      notice: client ? null : "Crypto worker is unavailable.",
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

        const client = workerRef.current;
        if (prfBytes && client) {
          const handedOff = prfBytes;
          prfBytes = null;
          try {
            await client.cachePendingRegistrationPrf({
              userId: user.id,
              credentialId: ceremony.credential.id,
              prfBytes: handedOff,
            });
          } catch {
            handedOff.fill(0);
          }
        } else if (prfBytes) {
          prfBytes.fill(0);
          prfBytes = null;
        }

        setDiagnostics({ ...currentDiagnostics, step: "done" });
        setAuthState({
          kind: "setup",
          user,
          notice: null,
        });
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
        await resolveAuthenticatedVault(
          user,
          transferredPrf,
          ceremony.credential.id,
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

  async function handleSetupVault(pin: string) {
    if (authState.kind !== "setup") {
      return;
    }

    const client = workerRef.current;
    if (!client) {
      setAuthError("Crypto worker is unavailable.");
      return;
    }

    const { user } = authState;
    setAuthBusy(true);
    setAuthBusyStep("unlocking");
    setAuthError(null);

    let vaultCreatedInWorker = false;
    try {
      const setup = await client.setupAccountVault({
        userId: user.id,
        pin,
      });
      vaultCreatedInWorker = true;
      const saved = await initVault(setup.slotsToUpload);
      setAuthState({
        kind: "unlocked",
        user,
        vault: {
          deviceId: setup.deviceId,
          kdf: setup.kdf,
          slots: saved.slots,
        },
        notice: null,
      });
    } catch (error: unknown) {
      if (vaultCreatedInWorker) {
        try {
          await client.lockVault();
        } catch {
          // Best-effort cleanup so the user can retry cleanly.
        }
      }
      setAuthError(
        getErrorMessage(error, "Failed to initialize account vault lock."),
      );
    } finally {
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
      await resolveAuthenticatedVault(
        verifiedUser,
        transferredPrf,
        ceremony.credential.id,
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

    const { user, slots } = authState;
    setAuthBusy(true);
    setAuthBusyStep("unlocking");
    setAuthError(null);

    try {
      const result = await client.unlockAccountVault({
        userId: user.id,
        slots,
        pin,
      });

      if (!result.unlocked || !result.deviceId || !result.kdf) {
        setAuthError("Failed to unlock vault with PIN.");
        return;
      }

      let updatedSlots = slots;
      if (result.newPrfSlot) {
        try {
          const savedSlot = await upsertVaultSlot(result.newPrfSlot);
          updatedSlots = mergeSlot(slots, savedSlot);
        } catch {
          // Do not block unlock if background passkey slot upload fails.
        }
      }

      setAuthState({
        kind: "unlocked",
        user,
        vault: {
          deviceId: result.deviceId,
          kdf: result.kdf,
          slots: updatedSlots,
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
      const bound = await client.bindPasskeyToUnlockedVault({
        prfBytes: payload.prfBytes,
        credentialId: payload.credentialId,
      });
      const savedSlot = await upsertVaultSlot(bound.slot);
      setAuthState((prev) =>
        prev.kind === "unlocked"
          ? {
              ...prev,
              vault: {
                ...prev.vault,
                slots: mergeSlot(prev.vault.slots, savedSlot),
              },
            }
          : prev,
      );
      return true;
    } catch {
      payload.prfBytes.fill(0);
      return false;
    }
  }

  async function handlePasskeyRemoved(credentialId: string): Promise<void> {
    setAuthState((prev) =>
      prev.kind === "unlocked"
        ? {
            ...prev,
            vault: {
              ...prev.vault,
              slots: prev.vault.slots.filter(
                (slot) => slot.credential_id !== credentialId,
              ),
            },
          }
        : prev,
    );
  }

  async function handleLockVault() {
    if (authState.kind !== "unlocked") {
      return;
    }

    const { user, vault } = authState;
    setAuthBusy(true);
    setAuthBusyStep("locking");
    setAuthError(null);

    try {
      await workerRef.current?.lockVault();
      let slots = vault.slots;
      try {
        const refreshed = await getVaultSlots();
        if (refreshed.configured) {
          slots = refreshed.slots;
        }
      } catch {
        // Keep current slots if refresh fails while offline.
      }
      setAuthState({
        kind: "locked",
        user,
        slots,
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
      if (authState.kind === "unlocked" && prfBytes) {
        const handedOff = prfBytes;
        prfBytes = null;
        await handlePasskeyAdded({
          credentialId: created.credential_id,
          prfBytes: handedOff,
        });
      }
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
              setAuthError(null);
              setAuthMethod("device-link");
              setPromptLabel(detectDefaultDeviceLabel());
              setPromptError(null);
              setPromptNotice(null);
              setShowPasskeyPrompt(true);
              try {
                const vaultResp = await getVaultSlots();
                if (!vaultResp.configured) {
                  setAuthState({
                    kind: "setup",
                    user,
                    notice: null,
                  });
                  return;
                }
                setAuthState({
                  kind: "locked",
                  user,
                  slots: vaultResp.slots,
                  notice:
                    "Device linked. Save a passkey for this browser or unlock your vault.",
                });
              } catch {
                setAuthState({
                  kind: "locked",
                  user,
                  slots: [],
                  notice:
                    "Device linked. Save a passkey for this browser or unlock your vault.",
                });
              }
            })();
          }}
        />
      )}

      {(authState.kind === "setup" ||
        authState.kind === "locked" ||
        authState.kind === "unlocked") &&
        promptNotice && (
          <p className="api-status api-status-ok" role="status">
            {promptNotice}
          </p>
        )}

      {(authState.kind === "setup" ||
        authState.kind === "locked" ||
        authState.kind === "unlocked") &&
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

      {authState.kind === "setup" && (
        <VaultSetupPanel
          user={authState.user}
          busy={authBusy}
          error={authError}
          notice={authState.notice}
          onSetupVault={handleSetupVault}
          onLogout={handleLogout}
        />
      )}

      {authState.kind === "locked" && (
        <>
          <VaultLockedPanel
            user={authState.user}
            busy={authBusy}
            busyStep={authBusyStep}
            error={authError}
            notice={authState.notice}
            pinFocusTrigger={pinFocusTrigger}
            diagnostics={diagnostics}
            onUnlockWithPasskey={handleUnlockWithPasskey}
            onUnlockWithPin={handleUnlockWithPin}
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
