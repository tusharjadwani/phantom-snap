import { useState, type FormEvent } from "react";
import type { AuthUser } from "../../lib/api";
import type { VaultKdf, VaultSlotSummary } from "../../workers/vault";
import { DeviceLinkPanel } from "./DeviceLinkPanel";
import type { WebAuthnDiagnostics } from "./webauthn";

export type AuthMode = "register" | "login";
type SignedOutTab = AuthMode | "link";

export type AuthBusyStep =
  | "contacting"
  | "waiting-passkey"
  | "verifying"
  | "unlocking"
  | "locking"
  | "logging-out";

export interface LockedVaultInfo {
  initialized: boolean;
  kdf: VaultKdf | null;
  slotCount: number;
  hasPrfSlot: boolean;
  hasPinSlot: boolean;
}

export interface UnlockedVaultInfo {
  deviceId: string;
  kdf: VaultKdf;
  slotCount: number;
  hasPrfSlot: boolean;
  hasPinSlot: boolean;
  slots: VaultSlotSummary[];
}

const USERNAME_PATTERN = /^[a-zA-Z0-9_-]{3,32}$/;

function formatKdfLabel(kdf: VaultKdf): string {
  return kdf === "webauthn-prf" ? "WebAuthn PRF" : "Local Vault PIN";
}

function formatPasskeyBusyLabel(busyStep: AuthBusyStep | null): string {
  switch (busyStep) {
    case "contacting":
      return "Contacting server…";
    case "verifying":
      return "Verifying…";
    case "unlocking":
      return "Unlocking…";
    case "waiting-passkey":
    default:
      return "Waiting for passkey…";
  }
}

export interface WebAuthnDiagnosticsBoxProps {
  diagnostics: WebAuthnDiagnostics;
}

export function WebAuthnDiagnosticsBox({
  diagnostics,
}: WebAuthnDiagnosticsBoxProps) {
  if (!import.meta.env.DEV) {
    return null;
  }

  const keysText =
    diagnostics.returnedExtensionKeys.length > 0
      ? diagnostics.returnedExtensionKeys.join(", ")
      : "none";

  return (
    <details className="diagnostics-box">
      <summary className="diagnostics-summary">WebAuthn Diagnostics</summary>
      <dl className="diagnostics-grid">
        <div className="diagnostics-row">
          <dt>step</dt>
          <dd>{diagnostics.step}</dd>
        </div>
        <div className="diagnostics-row">
          <dt>httpStatus</dt>
          <dd>{diagnostics.httpStatus ?? "—"}</dd>
        </div>
        <div className="diagnostics-row">
          <dt>allowCredentialsCount</dt>
          <dd>{diagnostics.allowCredentialsCount ?? "—"}</dd>
        </div>
        <div className="diagnostics-row">
          <dt>prfRequested</dt>
          <dd>{String(diagnostics.prfRequested)}</dd>
        </div>
        <div className="diagnostics-row">
          <dt>prfEnabled</dt>
          <dd>{String(diagnostics.prfEnabled)}</dd>
        </div>
        <div className="diagnostics-row">
          <dt>prfOutputReceived</dt>
          <dd>{String(diagnostics.prfOutputReceived)}</dd>
        </div>
        <div className="diagnostics-row">
          <dt>prfRetriedWithoutExt</dt>
          <dd>{String(diagnostics.prfRetriedWithoutExt)}</dd>
        </div>
        <div className="diagnostics-row">
          <dt>returnedExtensionKeys</dt>
          <dd>{keysText}</dd>
        </div>
        <div className="diagnostics-row">
          <dt>errorName</dt>
          <dd>{diagnostics.errorName ?? "—"}</dd>
        </div>
        <div className="diagnostics-row">
          <dt>errorMessage</dt>
          <dd>{diagnostics.errorMessage ?? "—"}</dd>
        </div>
      </dl>
    </details>
  );
}

export interface SignedOutPanelProps {
  busy: boolean;
  busyStep: AuthBusyStep | null;
  error: string | null;
  diagnostics: WebAuthnDiagnostics;
  onModeChange?: () => void;
  onSubmitPasskey: (mode: AuthMode, username: string) => Promise<void>;
  onLinked?: (user: AuthUser) => void;
}

export function SignedOutPanel({
  busy,
  busyStep,
  error,
  diagnostics,
  onModeChange,
  onSubmitPasskey,
  onLinked,
}: SignedOutPanelProps) {
  const [mode, setMode] = useState<SignedOutTab>("login");
  const [username, setUsername] = useState("");
  const [validationError, setValidationError] = useState<string | null>(null);

  const displayedError = validationError ?? error;

  function switchMode(nextMode: SignedOutTab) {
    if (busy) {
      return;
    }
    setMode(nextMode);
    setValidationError(null);
    onModeChange?.();
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || mode === "link") {
      return;
    }
    const trimmed = username.trim();
    if (trimmed !== username) {
      setUsername(trimmed);
    }
    if (!USERNAME_PATTERN.test(trimmed)) {
      setValidationError(
        "Username must be 3–32 characters using letters, digits, '_' or '-'.",
      );
      return;
    }
    setValidationError(null);
    await onSubmitPasskey(mode, trimmed);
  }

  return (
    <section className="panel" aria-label="Passkey authentication">
      <div className="tab-group" role="tablist" aria-label="Authentication mode">
        <button
          type="button"
          role="tab"
          aria-selected={mode === "login"}
          className={mode === "login" ? "tab-button tab-button-active" : "tab-button"}
          onClick={() => switchMode("login")}
          disabled={busy}
        >
          Sign In
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={mode === "register"}
          className={
            mode === "register" ? "tab-button tab-button-active" : "tab-button"
          }
          onClick={() => switchMode("register")}
          disabled={busy}
        >
          Create Account
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={mode === "link"}
          className={
            mode === "link" ? "tab-button tab-button-active" : "tab-button"
          }
          onClick={() => switchMode("link")}
          disabled={busy}
        >
          Link a Device
        </button>
      </div>

      {mode === "link" ? (
        <DeviceLinkPanel onLinked={(user) => onLinked?.(user)} />
      ) : (
        <>
          <form
            className="auth-form"
            noValidate
            onSubmit={(event) => void handleSubmit(event)}
          >
            <label className="field-label" htmlFor="auth-username">
              Username
            </label>
            <input
              id="auth-username"
              name="username"
              type="text"
              className="text-input"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              autoComplete="username webauthn"
              placeholder="e.g. alice_01"
              minLength={3}
              maxLength={32}
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              disabled={busy}
              required
            />
            <p className="field-hint">
              3–32 characters: ASCII letters, numbers, <code>_</code> or{" "}
              <code>-</code>. Secured with a hardware-backed passkey.
            </p>

            <button
              type="submit"
              className="primary-button"
              disabled={busy}
              aria-busy={busy}
            >
              {busy
                ? formatPasskeyBusyLabel(busyStep)
                : mode === "register"
                  ? "Create Account with Passkey"
                  : "Sign In with Passkey"}
            </button>

            {displayedError && (
              <p className="form-error" role="alert">
                {displayedError}
              </p>
            )}
          </form>

          {import.meta.env.DEV && (
            <WebAuthnDiagnosticsBox diagnostics={diagnostics} />
          )}
        </>
      )}
    </section>
  );
}

export interface VaultLockedPanelProps {
  user: AuthUser;
  vaultInfo: LockedVaultInfo;
  busy: boolean;
  busyStep: AuthBusyStep | null;
  error: string | null;
  notice: string | null;
  diagnostics: WebAuthnDiagnostics;
  onUnlockWithPasskey: () => Promise<void>;
  onUnlockWithPin: (pin: string) => Promise<void>;
  onResetVault: () => Promise<void>;
  onLogout: () => Promise<void>;
}

export function VaultLockedPanel({
  user,
  vaultInfo,
  busy,
  busyStep,
  error,
  notice,
  diagnostics,
  onUnlockWithPasskey,
  onUnlockWithPin,
  onResetVault,
  onLogout,
}: VaultLockedPanelProps) {
  const canUsePin = !vaultInfo.initialized || vaultInfo.hasPinSlot;
  const [showPinForm, setShowPinForm] = useState(
    vaultInfo.initialized && vaultInfo.hasPinSlot && !vaultInfo.hasPrfSlot,
  );
  const [pin, setPin] = useState("");
  const [confirmPin, setConfirmPin] = useState("");
  const [validationError, setValidationError] = useState<string | null>(null);
  const [confirmingReset, setConfirmingReset] = useState(false);

  const isFirstPinSetup = !vaultInfo.initialized;
  const displayedError = validationError ?? error;

  async function handlePinSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pin.length < 8) {
      setValidationError("Local Vault PIN must be at least 8 characters.");
      return;
    }
    if (isFirstPinSetup && pin !== confirmPin) {
      setValidationError("PIN entries do not match.");
      return;
    }

    const candidatePin = pin;
    setPin("");
    setConfirmPin("");
    setValidationError(null);
    await onUnlockWithPin(candidatePin);
  }

  async function handleConfirmReset() {
    setConfirmingReset(false);
    setShowPinForm(false);
    setPin("");
    setConfirmPin("");
    setValidationError(null);
    await onResetVault();
  }

  return (
    <section className="panel" aria-label="Unlock local vault">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">Unlock Vault</h2>
          <p className="panel-subtitle">
            Signed in as <span className="handle">@{user.username}</span>
          </p>
        </div>
        <span className="badge badge-warn">Locked</span>
      </div>

      {notice && (
        <p className="panel-notice" role="status">
          {notice}
        </p>
      )}

      {vaultInfo.initialized && vaultInfo.kdf && (
        <p className="field-hint">
          This device vault is sealed with{" "}
          <strong>{formatKdfLabel(vaultInfo.kdf)}</strong>.
        </p>
      )}

      <div className="stack-actions">
        <button
          type="button"
          className="primary-button"
          onClick={() => void onUnlockWithPasskey()}
          disabled={busy}
        >
          {busy ? formatPasskeyBusyLabel(busyStep) : "Unlock with Passkey"}
        </button>

        <button
          type="button"
          className="secondary-button"
          onClick={() => {
            setShowPinForm((prev) => !prev);
            setValidationError(null);
          }}
          disabled={busy || !canUsePin}
          title={
            canUsePin
              ? undefined
              : "No Backup Vault PIN is configured for this browser"
          }
        >
          {showPinForm && canUsePin
            ? "Hide Local Vault PIN"
            : "Use Local Vault PIN"}
        </button>
      </div>

      {!canUsePin && (
        <p className="field-hint">
          Only Passkey PRF is configured for this browser&apos;s vault. Unlock
          with your passkey, or use Reset Local Device Vault below if you
          removed the original passkey.
        </p>
      )}

      {showPinForm && canUsePin && (
        <form
          className="auth-form pin-form"
          noValidate
          onSubmit={(event) => void handlePinSubmit(event)}
        >
          <label className="field-label" htmlFor="vault-pin">
            {isFirstPinSetup ? "Create Local Vault PIN" : "Local Vault PIN"}
          </label>
          <input
            id="vault-pin"
            name="pin"
            type="password"
            className="text-input"
            autoComplete={isFirstPinSetup ? "new-password" : "current-password"}
            placeholder="At least 8 characters"
            minLength={8}
            value={pin}
            onChange={(event) => setPin(event.target.value)}
            disabled={busy}
            required
          />

          {isFirstPinSetup && (
            <>
              <label className="field-label" htmlFor="vault-pin-confirm">
                Confirm Local Vault PIN
              </label>
              <input
                id="vault-pin-confirm"
                name="confirmPin"
                type="password"
                className="text-input"
                autoComplete="new-password"
                placeholder="Re-enter PIN"
                minLength={8}
                value={confirmPin}
                onChange={(event) => setConfirmPin(event.target.value)}
                disabled={busy}
                required
              />
            </>
          )}

          <p className="field-hint">
            Used only on this device to seal IndexedDB with a non-extractable
            AES-256-GCM wrapping key. Never sent to the server.
          </p>

          <button
            type="submit"
            className="secondary-button"
            disabled={busy}
            aria-busy={busy}
          >
            {busy
              ? "Deriving key…"
              : isFirstPinSetup
                ? "Create & Unlock Vault"
                : "Unlock with PIN"}
          </button>
        </form>
      )}

      {vaultInfo.initialized && (
        <div className="subsection vault-reset-section">
          {!confirmingReset ? (
            <button
              type="button"
              className="ghost-button"
              onClick={() => setConfirmingReset(true)}
              disabled={busy}
            >
              Reset Local Device Vault
            </button>
          ) : (
            <div
              className="reset-confirm-box"
              role="region"
              aria-label="Confirm local vault reset"
            >
              <p className="field-hint">
                This clears only this browser&apos;s encrypted local vault and
                creates fresh device encryption keys. Your account and passkeys
                remain intact.
              </p>
              <div className="button-row">
                <button
                  type="button"
                  className="danger-button"
                  onClick={() => void handleConfirmReset()}
                  disabled={busy}
                >
                  Confirm Reset
                </button>
                <button
                  type="button"
                  className="ghost-button"
                  onClick={() => setConfirmingReset(false)}
                  disabled={busy}
                >
                  Cancel
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      {displayedError && (
        <p className="form-error" role="alert">
          {displayedError}
        </p>
      )}

      {import.meta.env.DEV && (
        <WebAuthnDiagnosticsBox diagnostics={diagnostics} />
      )}

      <div className="panel-footer">
        <button
          type="button"
          className="ghost-button"
          onClick={() => void onLogout()}
          disabled={busy}
        >
          Log Out
        </button>
      </div>
    </section>
  );
}

export interface VaultUnlockedPanelProps {
  user: AuthUser;
  vault: UnlockedVaultInfo;
  busy: boolean;
  error: string | null;
  notice?: string | null;
  onAuthorizePasskey: () => Promise<void>;
  onSaveBackupPin: (pin: string) => Promise<void>;
  onLockVault: () => Promise<void>;
  onLogout: () => Promise<void>;
}

export function VaultUnlockedPanel({
  user,
  vault,
  busy,
  error,
  notice = null,
  onAuthorizePasskey,
  onSaveBackupPin,
  onLockVault,
  onLogout,
}: VaultUnlockedPanelProps) {
  const [showBackupPinForm, setShowBackupPinForm] = useState(false);
  const [backupPin, setBackupPin] = useState("");
  const [confirmBackupPin, setConfirmBackupPin] = useState("");
  const [pinError, setPinError] = useState<string | null>(null);

  const prfSlotCount = vault.slots.filter(
    (slot) => slot.kdf === "webauthn-prf",
  ).length;
  const displayedError = pinError ?? error;

  async function handleBackupPinSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (backupPin.length < 8) {
      setPinError("Backup Vault PIN must be at least 8 characters.");
      return;
    }
    if (backupPin !== confirmBackupPin) {
      setPinError("Backup PIN entries do not match.");
      return;
    }

    const candidatePin = backupPin;
    setBackupPin("");
    setConfirmBackupPin("");
    setPinError(null);
    await onSaveBackupPin(candidatePin);
    setShowBackupPinForm(false);
  }

  return (
    <section className="panel" aria-label="Vault session status">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">@{user.username}</h2>
          <p className="panel-subtitle">Encrypted device vault unlocked</p>
        </div>
        <span className="badge badge-ok">Unlocked</span>
      </div>

      <dl className="meta-list">
        <div className="meta-row">
          <dt className="meta-label">Custody Mode</dt>
          <dd className="meta-value">{formatKdfLabel(vault.kdf)}</dd>
        </div>
        <div className="meta-row">
          <dt className="meta-label">Device ID</dt>
          <dd className="meta-value mono-value">{vault.deviceId}</dd>
        </div>
      </dl>

      <div className="subsection vault-methods-section">
        <h3 className="subsection-title">Vault Unlock Methods</h3>
        <div className="slot-badges">
          {prfSlotCount > 0 && (
            <span className="badge badge-ok">
              Passkey PRF ({prfSlotCount})
            </span>
          )}
          {vault.hasPinSlot && (
            <span className="badge badge-neutral">Backup PIN</span>
          )}
        </div>

        <div className="stack-actions">
          <button
            type="button"
            className="secondary-button"
            onClick={() => void onAuthorizePasskey()}
            disabled={busy}
          >
            Authorize Another Passkey for Vault
          </button>

          <button
            type="button"
            className="secondary-button"
            onClick={() => {
              setShowBackupPinForm((prev) => !prev);
              setPinError(null);
            }}
            disabled={busy}
          >
            {showBackupPinForm
              ? "Cancel Backup PIN"
              : vault.hasPinSlot
                ? "Update Backup Vault PIN"
                : "Add / Update Backup Vault PIN"}
          </button>
        </div>

        {showBackupPinForm && (
          <form
            className="auth-form pin-form"
            noValidate
            onSubmit={(event) => void handleBackupPinSubmit(event)}
          >
            <label className="field-label" htmlFor="backup-vault-pin">
              Backup Vault PIN
            </label>
            <input
              id="backup-vault-pin"
              name="backupPin"
              type="password"
              className="text-input"
              autoComplete="new-password"
              placeholder="At least 8 characters"
              minLength={8}
              value={backupPin}
              onChange={(event) => setBackupPin(event.target.value)}
              disabled={busy}
              required
            />

            <label className="field-label" htmlFor="backup-vault-pin-confirm">
              Confirm Backup Vault PIN
            </label>
            <input
              id="backup-vault-pin-confirm"
              name="confirmBackupPin"
              type="password"
              className="text-input"
              autoComplete="new-password"
              placeholder="Re-enter Backup PIN"
              minLength={8}
              value={confirmBackupPin}
              onChange={(event) => setConfirmBackupPin(event.target.value)}
              disabled={busy}
              required
            />

            <button
              type="submit"
              className="primary-button"
              disabled={busy}
              aria-busy={busy}
            >
              Save Backup PIN
            </button>
          </form>
        )}
      </div>

      {notice && (
        <p className="api-status api-status-ok" role="status">
          {notice}
        </p>
      )}

      {displayedError && (
        <p className="form-error" role="alert">
          {displayedError}
        </p>
      )}

      <div className="button-row">
        <button
          type="button"
          className="secondary-button"
          onClick={() => void onLockVault()}
          disabled={busy}
        >
          Lock Vault
        </button>
        <button
          type="button"
          className="danger-button"
          onClick={() => void onLogout()}
          disabled={busy}
        >
          Log Out
        </button>
      </div>
    </section>
  );
}
