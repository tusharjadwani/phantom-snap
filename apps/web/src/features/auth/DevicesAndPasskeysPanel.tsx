import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import {
  addPasskeyFinish,
  addPasskeyStart,
  ApiError,
  approveDeviceLink,
  approveDeviceLinkCode,
  deletePasskey,
  inspectDeviceLink,
  inspectDeviceLinkCode,
  listPasskeys,
  type PasskeySummary,
} from "../../lib/api";
import { detectDefaultDeviceLabel, isInvalidStateError } from "./deviceLabel";
import {
  parseLinkPayload,
  parsePairingCode,
  type ParsedLinkPayload,
} from "./linkPayload";
import { createPasskeyCredential } from "./webauthn";

export type AuthMethod = "passkey" | "device-link" | "session";

export interface DevicesAndPasskeysPanelProps {
  authMethod?: AuthMethod;
  refreshKey?: number;
  vaultUnlocked?: boolean;
  onPasskeyAdded?: (payload: {
    credentialId: string;
    prfBytes: Uint8Array | null;
  }) => Promise<boolean>;
  onPasskeyRemoved?: (credentialId: string) => Promise<void>;
}

type PendingApprovalTarget =
  | { kind: "payload"; payload: ParsedLinkPayload }
  | { kind: "pairing-code"; pairingCode: string };

interface BarcodeDetectorLike {
  detect(source: ImageBitmapSource): Promise<Array<{ rawValue?: string }>>;
}

interface BarcodeDetectorConstructor {
  new (options?: { formats?: string[] }): BarcodeDetectorLike;
}

interface WindowWithBarcodeDetector extends Window {
  BarcodeDetector?: BarcodeDetectorConstructor;
}

function getErrorText(error: unknown, fallback: string): string {
  if (error instanceof ApiError) {
    return error.message;
  }
  if (error instanceof Error && error.message.trim().length > 0) {
    return error.message;
  }
  return fallback;
}

function formatCreatedAt(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return iso;
  }
  return date.toLocaleDateString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
  });
}

function hasBarcodeDetectorSupport(): boolean {
  if (typeof window === "undefined") {
    return false;
  }
  return typeof (window as WindowWithBarcodeDetector).BarcodeDetector === "function";
}

function stopMediaStream(stream: MediaStream | null) {
  if (!stream) {
    return;
  }
  for (const track of stream.getTracks()) {
    track.stop();
  }
}

export function DevicesAndPasskeysPanel({
  authMethod = "session",
  refreshKey = 0,
  vaultUnlocked = false,
  onPasskeyAdded,
  onPasskeyRemoved,
}: DevicesAndPasskeysPanelProps) {
  const [passkeys, setPasskeys] = useState<PasskeySummary[]>([]);
  const [loadingPasskeys, setLoadingPasskeys] = useState(true);
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const [passkeyLabel, setPasskeyLabel] = useState(() => detectDefaultDeviceLabel());
  const [passkeyError, setPasskeyError] = useState<string | null>(null);
  const [passkeyNotice, setPasskeyNotice] = useState<string | null>(null);

  const [manualCode, setManualCode] = useState("");
  const [linkBusy, setLinkBusy] = useState(false);
  const [linkError, setLinkError] = useState<string | null>(null);
  const [linkNotice, setLinkNotice] = useState<string | null>(null);
  const [pendingApproval, setPendingApproval] = useState<{
    target: PendingApprovalTarget;
    pairingCode: string;
    expiresInSecs: number;
  } | null>(null);

  const [scanning, setScanning] = useState(false);
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const scanTimerRef = useRef<number | null>(null);
  const scanSessionRef = useRef(0);
  const mountedRef = useRef(true);

  const supportsBarcodeDetector = hasBarcodeDetectorSupport();

  const stopCamera = useCallback(() => {
    scanSessionRef.current += 1;
    if (scanTimerRef.current !== null) {
      window.clearInterval(scanTimerRef.current);
      scanTimerRef.current = null;
    }
    stopMediaStream(streamRef.current);
    streamRef.current = null;
    if (videoRef.current) {
      videoRef.current.srcObject = null;
    }
    if (mountedRef.current) {
      setScanning(false);
    }
  }, []);

  const refreshPasskeys = useCallback(async () => {
    setLoadingPasskeys(true);
    try {
      const items = await listPasskeys();
      if (mountedRef.current) {
        setPasskeys(Array.isArray(items) ? items : []);
      }
    } catch (err: unknown) {
      if (mountedRef.current) {
        setPasskeyError(getErrorText(err, "Failed to load enrolled passkeys."));
      }
    } finally {
      if (mountedRef.current) {
        setLoadingPasskeys(false);
      }
    }
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    void refreshPasskeys();
    return () => {
      mountedRef.current = false;
      stopCamera();
    };
  }, [refreshPasskeys, refreshKey, stopCamera]);

  const inspectRawInput = useCallback(async (raw: string) => {
    const trimmed = raw.trim();
    const payload = parseLinkPayload(trimmed);
    const pairingCode = payload ? null : parsePairingCode(trimmed);

    if (!payload && !pairingCode) {
      setLinkError(
        "Enter a valid 8-character pairing code (e.g. ABCD-EFGH) or full pslink:v1:... link code.",
      );
      return;
    }

    setLinkBusy(true);
    setLinkError(null);
    setLinkNotice(null);
    setPendingApproval(null);

    try {
      if (payload) {
        const info = await inspectDeviceLink(payload.linkId, payload.approveCode);
        setPendingApproval({
          target: { kind: "payload", payload },
          pairingCode: info.pairing_code,
          expiresInSecs: info.expires_in_secs,
        });
      } else if (pairingCode) {
        const info = await inspectDeviceLinkCode(pairingCode);
        setPendingApproval({
          target: { kind: "pairing-code", pairingCode },
          pairingCode: info.pairing_code,
          expiresInSecs: info.expires_in_secs,
        });
      }
    } catch (err: unknown) {
      setLinkError(getErrorText(err, "Invalid or expired link request."));
    } finally {
      setLinkBusy(false);
    }
  }, []);

  // Attach the active MediaStream after the <video> element renders, wait for
  // metadata/playback, surface any play() errors, and only then start scanning.
  useEffect(() => {
    if (!scanning) {
      return;
    }
    const video = videoRef.current;
    const stream = streamRef.current;
    if (!video || !stream) {
      return;
    }

    let cancelled = false;
    const currentSession = scanSessionRef.current;

    const cleanupListeners = () => {
      video.removeEventListener("loadedmetadata", onReady);
    };

    let onReady = () => {};

    const startPlaybackAndDetect = async () => {
      try {
        video.srcObject = stream;

        if (video.readyState < 2) {
          await new Promise<void>((resolve) => {
            let settled = false;
            const finish = () => {
              if (!settled) {
                settled = true;
                cleanupListeners();
                resolve();
              }
            };
            onReady = finish;
            video.addEventListener("loadedmetadata", onReady, { once: true });
            if (cancelled || video.readyState >= 2) {
              finish();
            }
          });
        }

        if (cancelled || scanSessionRef.current !== currentSession) {
          return;
        }

        await video.play();

        if (cancelled || scanSessionRef.current !== currentSession) {
          return;
        }

        const Detector = (window as WindowWithBarcodeDetector).BarcodeDetector;
        if (typeof Detector !== "function") {
          setLinkError("QR barcode detection is unavailable in this browser.");
          stopCamera();
          return;
        }
        const detector = new Detector({ formats: ["qr_code"] });

        scanTimerRef.current = window.setInterval(() => {
          void (async () => {
            const activeVideo = videoRef.current;
            if (
              cancelled ||
              scanSessionRef.current !== currentSession ||
              !activeVideo ||
              activeVideo.readyState < 2 ||
              activeVideo.videoWidth <= 0 ||
              activeVideo.videoHeight <= 0
            ) {
              return;
            }
            try {
              const barcodes = await detector.detect(activeVideo);
              for (const barcode of barcodes) {
                if (barcode.rawValue && parseLinkPayload(barcode.rawValue)) {
                  const scannedValue = barcode.rawValue;
                  stopCamera();
                  setManualCode(scannedValue);
                  await inspectRawInput(scannedValue);
                  return;
                }
              }
            } catch {
              // Ignore transient detection frame errors.
            }
          })();
        }, 350);
      } catch (err: unknown) {
        if (cancelled || scanSessionRef.current !== currentSession) {
          return;
        }
        stopCamera();
        setLinkError(
          getErrorText(err, "Could not start camera preview for QR scan."),
        );
      }
    };

    void startPlaybackAndDetect();

    return () => {
      cancelled = true;
      cleanupListeners();
      if (scanTimerRef.current !== null) {
        window.clearInterval(scanTimerRef.current);
        scanTimerRef.current = null;
      }
    };
  }, [scanning, stopCamera, inspectRawInput]);

  async function handleAddPasskey(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (passkeyBusy) {
      return;
    }

    const trimmedLabel = passkeyLabel.trim();
    if (!trimmedLabel) {
      setPasskeyError("Please enter a label for this device.");
      return;
    }

    setPasskeyBusy(true);
    setPasskeyError(null);
    setPasskeyNotice(null);

    let prfBytes: Uint8Array | null = null;

    try {
      const challenge = await addPasskeyStart(trimmedLabel);
      const ceremony = await createPasskeyCredential(challenge.publicKey);
      prfBytes = ceremony.prfBytes;

      const created = await addPasskeyFinish(
        challenge.challenge_id,
        ceremony.credential,
      );
      setPasskeys((prev) => [...prev, created]);
      setPasskeyLabel(detectDefaultDeviceLabel());

      if (vaultUnlocked) {
        if (prfBytes && onPasskeyAdded) {
          const handedOff = prfBytes;
          prfBytes = null;
          const bound = await onPasskeyAdded({
            credentialId: created.credential_id,
            prfBytes: handedOff,
          });
          if (bound) {
            setPasskeyNotice(
              `Added passkey "${created.label}" and authorized it for this browser's vault.`,
            );
          } else {
            setPasskeyNotice(
              "Passkey saved. To unlock this browser's vault with it before removing older passkeys, click 'Authorize Another Passkey for Vault' above.",
            );
          }
        } else {
          setPasskeyNotice(
            "Passkey saved. To unlock this browser's vault with it before removing older passkeys, click 'Authorize Another Passkey for Vault' above.",
          );
        }
      } else {
        setPasskeyNotice(`Added passkey "${created.label}".`);
      }
    } catch (err: unknown) {
      if (isInvalidStateError(err)) {
        setPasskeyError(
          "This browser or authenticator already has a passkey registered for your account.",
        );
      } else {
        setPasskeyError(getErrorText(err, "Failed to add passkey."));
      }
    } finally {
      if (prfBytes) {
        prfBytes.fill(0);
      }
      setPasskeyBusy(false);
    }
  }

  async function handleDeletePasskey(credentialId: string) {
    if (passkeyBusy || passkeys.length <= 1) {
      return;
    }

    setPasskeyBusy(true);
    setPasskeyError(null);
    setPasskeyNotice(null);

    try {
      await deletePasskey(credentialId);
      setPasskeys((prev) => prev.filter((item) => item.credential_id !== credentialId));
      if (vaultUnlocked && onPasskeyRemoved) {
        try {
          await onPasskeyRemoved(credentialId);
        } catch {
          // Ignore if passkey was not bound to this browser's vault or is the last slot.
        }
      }
      setPasskeyNotice("Passkey removed.");
    } catch (err: unknown) {
      setPasskeyError(getErrorText(err, "Failed to remove passkey."));
    } finally {
      setPasskeyBusy(false);
    }
  }

  async function handleInspectSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (linkBusy) {
      return;
    }
    await inspectRawInput(manualCode);
  }

  async function handleApproveDevice() {
    if (!pendingApproval || linkBusy) {
      return;
    }

    setLinkBusy(true);
    setLinkError(null);
    setLinkNotice(null);

    try {
      if (pendingApproval.target.kind === "payload") {
        await approveDeviceLink(
          pendingApproval.target.payload.linkId,
          pendingApproval.target.payload.approveCode,
        );
      } else {
        await approveDeviceLinkCode(pendingApproval.target.pairingCode);
      }
      setPendingApproval(null);
      setManualCode("");
      setLinkNotice(
        "Device approved. Your other device will finish signing in shortly.",
      );
    } catch (err: unknown) {
      setLinkError(getErrorText(err, "Failed to approve device."));
    } finally {
      setLinkBusy(false);
    }
  }

  async function handleStartScan() {
    if (!supportsBarcodeDetector || scanning) {
      return;
    }
    setLinkError(null);
    setLinkNotice(null);
    setPendingApproval(null);

    if (
      !navigator.mediaDevices ||
      typeof navigator.mediaDevices.getUserMedia !== "function"
    ) {
      setLinkError("Camera API is unavailable in this browser.");
      return;
    }

    const requestSession = ++scanSessionRef.current;

    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: "environment" },
      });

      // If the user cancelled or the component unmounted while waiting for permission,
      // immediately stop every track so the camera indicator turns off right away.
      if (!mountedRef.current || scanSessionRef.current !== requestSession) {
        stopMediaStream(stream);
        return;
      }

      streamRef.current = stream;
      setScanning(true);
    } catch (err: unknown) {
      if (mountedRef.current && scanSessionRef.current === requestSession) {
        stopCamera();
        setLinkError(getErrorText(err, "Could not access camera for QR scan."));
      }
    }
  }

  const addPasskeyForm = (
    <form
      className="auth-form"
      onSubmit={(event) => void handleAddPasskey(event)}
    >
      <label className="field-label" htmlFor="new-passkey-label">
        Device Label
      </label>
      <input
        id="new-passkey-label"
        type="text"
        className="text-input"
        placeholder="e.g. Chrome on Windows"
        maxLength={48}
        value={passkeyLabel}
        onChange={(event) => setPasskeyLabel(event.target.value)}
        disabled={passkeyBusy}
        required
      />
      <button
        type="submit"
        className="secondary-button"
        disabled={passkeyBusy || passkeyLabel.trim().length === 0}
        aria-busy={passkeyBusy}
      >
        {passkeyBusy
          ? "Enrolling passkey…"
          : authMethod === "passkey"
            ? "Add Another Passkey"
            : "Add Passkey for This Browser"}
      </button>
    </form>
  );

  return (
    <section className="panel" aria-label="Devices and passkeys">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">Devices &amp; Passkeys</h2>
          <p className="panel-subtitle">
            Manage passkeys and link any device to your account
          </p>
        </div>
      </div>

      <div className="subsection">
        <h3 className="subsection-title">Enrolled Passkeys</h3>

        {authMethod === "passkey" && (
          <p className="auth-method-note" role="status">
            Signed in with a passkey on this browser
          </p>
        )}

        {loadingPasskeys ? (
          <p className="panel-subtitle">Loading passkeys…</p>
        ) : passkeys.length === 0 ? (
          <p className="field-hint">No passkeys found.</p>
        ) : (
          <ul className="passkey-list">
            {passkeys.map((item) => (
              <li key={item.credential_id} className="passkey-row">
                <div className="passkey-info">
                  <span className="passkey-label">{item.label}</span>
                  <span className="field-hint">
                    Added {formatCreatedAt(item.created_at)}
                  </span>
                </div>
                <button
                  type="button"
                  className="ghost-button"
                  onClick={() => void handleDeletePasskey(item.credential_id)}
                  disabled={passkeyBusy || passkeys.length <= 1}
                  aria-busy={passkeyBusy}
                  title={
                    passkeys.length <= 1
                      ? "At least one passkey is required"
                      : undefined
                  }
                >
                  Remove
                </button>
              </li>
            ))}
          </ul>
        )}

        {authMethod === "passkey" ? (
          <details className="passkey-details">
            <summary className="passkey-details-summary">
              Add a backup passkey or another authenticator
            </summary>
            {addPasskeyForm}
          </details>
        ) : (
          addPasskeyForm
        )}

        {passkeyNotice && (
          <p className="api-status api-status-ok" role="status">
            {passkeyNotice}
          </p>
        )}
        {passkeyError && (
          <p className="form-error" role="alert">
            {passkeyError}
          </p>
        )}
      </div>

      <div className="subsection">
        <h3 className="subsection-title">Link Another Device</h3>
        <p className="field-hint">
          Scan the QR code shown on your other device, or enter its 8-character
          pairing code or full link code.
        </p>

        {supportsBarcodeDetector && !scanning && (
          <button
            type="button"
            className="secondary-button"
            onClick={() => void handleStartScan()}
            disabled={linkBusy}
            aria-busy={linkBusy}
          >
            Scan QR with Camera
          </button>
        )}

        {scanning && (
          <div className="scanner-box">
            <video
              ref={videoRef}
              className="scanner-video"
              autoPlay
              playsInline
              muted
              aria-label="QR scanner preview"
            />
            <button
              type="button"
              className="ghost-button"
              onClick={stopCamera}
            >
              Cancel Scan
            </button>
          </div>
        )}

        <form
          className="auth-form"
          onSubmit={(event) => void handleInspectSubmit(event)}
        >
          <label className="field-label" htmlFor="manual-link-code">
            Enter Pairing Code or Link Code
          </label>
          <input
            id="manual-link-code"
            type="text"
            className="text-input mono-value"
            placeholder="e.g. ABCD-EFGH or pslink:v1:..."
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            value={manualCode}
            onChange={(event) => setManualCode(event.target.value)}
            disabled={linkBusy}
          />
          <button
            type="submit"
            className="secondary-button"
            disabled={linkBusy}
            aria-busy={linkBusy}
          >
            {linkBusy ? "Checking…" : "Verify Code"}
          </button>
        </form>

        {pendingApproval && (
          <div
            className="link-confirm-box"
            role="region"
            aria-label="Confirm device link"
          >
            {pendingApproval.target.kind === "payload" ? (
              <p className="panel-subtitle">
                Confirm this code matches your other device:{" "}
                <strong className="verification-code">
                  {pendingApproval.pairingCode}
                </strong>
              </p>
            ) : (
              <p className="panel-subtitle">
                Link code{" "}
                <strong className="verification-code">
                  {pendingApproval.pairingCode}
                </strong>{" "}
                verified. Tap Approve Device to sign in.
              </p>
            )}
            <div className="button-row">
              <button
                type="button"
                className="primary-button"
                onClick={() => void handleApproveDevice()}
                disabled={linkBusy}
                aria-busy={linkBusy}
              >
                Approve Device
              </button>
              <button
                type="button"
                className="ghost-button"
                onClick={() => setPendingApproval(null)}
                disabled={linkBusy}
              >
                Cancel
              </button>
            </div>
          </div>
        )}

        {linkNotice && (
          <p className="api-status api-status-ok" role="status">
            {linkNotice}
          </p>
        )}
        {linkError && (
          <p className="form-error" role="alert">
            {linkError}
          </p>
        )}
      </div>
    </section>
  );
}
