import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import {
  addPasskeyFinish,
  addPasskeyStart,
  ApiError,
  approveDeviceLink,
  deletePasskey,
  inspectDeviceLink,
  listPasskeys,
  type PasskeySummary,
} from "../../lib/api";
import { parseLinkPayload, type ParsedLinkPayload } from "./linkPayload";
import { createPasskeyCredential } from "./webauthn";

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

export function DevicesAndPasskeysPanel() {
  const [passkeys, setPasskeys] = useState<PasskeySummary[]>([]);
  const [loadingPasskeys, setLoadingPasskeys] = useState(true);
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const [passkeyLabel, setPasskeyLabel] = useState("");
  const [passkeyError, setPasskeyError] = useState<string | null>(null);
  const [passkeyNotice, setPasskeyNotice] = useState<string | null>(null);

  const [pasteCode, setPasteCode] = useState("");
  const [linkBusy, setLinkBusy] = useState(false);
  const [linkError, setLinkError] = useState<string | null>(null);
  const [linkNotice, setLinkNotice] = useState<string | null>(null);
  const [pendingApproval, setPendingApproval] = useState<{
    payload: ParsedLinkPayload;
    verificationCode: string;
    expiresInSecs: number;
  } | null>(null);

  const [scanning, setScanning] = useState(false);
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const scanTimerRef = useRef<number | null>(null);

  const supportsBarcodeDetector = hasBarcodeDetectorSupport();

  const stopCamera = useCallback(() => {
    if (scanTimerRef.current !== null) {
      window.clearInterval(scanTimerRef.current);
      scanTimerRef.current = null;
    }
    if (streamRef.current) {
      for (const track of streamRef.current.getTracks()) {
        track.stop();
      }
      streamRef.current = null;
    }
    if (videoRef.current) {
      videoRef.current.srcObject = null;
    }
    setScanning(false);
  }, []);

  const refreshPasskeys = useCallback(async () => {
    setLoadingPasskeys(true);
    try {
      const items = await listPasskeys();
      setPasskeys(Array.isArray(items) ? items : []);
    } catch (err: unknown) {
      setPasskeyError(getErrorText(err, "Failed to load enrolled passkeys."));
    } finally {
      setLoadingPasskeys(false);
    }
  }, []);

  useEffect(() => {
    void refreshPasskeys();
    return () => {
      stopCamera();
    };
  }, [refreshPasskeys, stopCamera]);

  async function inspectRawPayload(raw: string) {
    const parsed = parseLinkPayload(raw);
    if (!parsed) {
      setLinkError(
        "Invalid link code. Expected format pslink:v1:<id>:<approve_code>.",
      );
      return;
    }

    setLinkBusy(true);
    setLinkError(null);
    setLinkNotice(null);
    setPendingApproval(null);

    try {
      const info = await inspectDeviceLink(parsed.linkId, parsed.approveCode);
      setPendingApproval({
        payload: parsed,
        verificationCode: info.verification_code,
        expiresInSecs: info.expires_in_secs,
      });
    } catch (err: unknown) {
      setLinkError(getErrorText(err, "Invalid or expired link request."));
    } finally {
      setLinkBusy(false);
    }
  }

  async function handleAddPasskey(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (passkeyBusy) {
      return;
    }

    setPasskeyBusy(true);
    setPasskeyError(null);
    setPasskeyNotice(null);

    let prfBytes: Uint8Array | null = null;

    try {
      const challenge = await addPasskeyStart(passkeyLabel);
      const ceremony = await createPasskeyCredential(challenge.publicKey);
      prfBytes = ceremony.prfBytes;

      const created = await addPasskeyFinish(
        challenge.challenge_id,
        ceremony.credential,
      );
      setPasskeys((prev) => [...prev, created]);
      setPasskeyLabel("");
      setPasskeyNotice(`Added passkey "${created.label}".`);
    } catch (err: unknown) {
      setPasskeyError(getErrorText(err, "Failed to add passkey."));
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
    await inspectRawPayload(pasteCode);
  }

  async function handleApproveDevice() {
    if (!pendingApproval || linkBusy) {
      return;
    }

    setLinkBusy(true);
    setLinkError(null);
    setLinkNotice(null);

    try {
      await approveDeviceLink(
        pendingApproval.payload.linkId,
        pendingApproval.payload.approveCode,
      );
      setPendingApproval(null);
      setPasteCode("");
      setLinkNotice(
        "Device approved. Your other browser will finish signing in shortly.",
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

    if (!navigator.mediaDevices || typeof navigator.mediaDevices.getUserMedia !== "function") {
      setLinkError("Camera API is unavailable in this browser.");
      return;
    }

    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: "environment" },
      });
      streamRef.current = stream;
      setScanning(true);

      const Detector = (window as WindowWithBarcodeDetector).BarcodeDetector!;
      const detector = new Detector({ formats: ["qr_code"] });

      window.setTimeout(() => {
        if (videoRef.current && streamRef.current) {
          videoRef.current.srcObject = streamRef.current;
          void videoRef.current.play().catch(() => {});
        }
      }, 0);

      scanTimerRef.current = window.setInterval(() => {
        void (async () => {
          const video = videoRef.current;
          if (!video || video.readyState < 2) {
            return;
          }
          try {
            const barcodes = await detector.detect(video);
            for (const barcode of barcodes) {
              if (barcode.rawValue) {
                const parsed = parseLinkPayload(barcode.rawValue);
                if (parsed) {
                  stopCamera();
                  setPasteCode(barcode.rawValue);
                  await inspectRawPayload(barcode.rawValue);
                  return;
                }
              }
            }
          } catch {
            // Ignore transient detection frame errors.
          }
        })();
      }, 350);
    } catch (err: unknown) {
      stopCamera();
      setLinkError(getErrorText(err, "Could not access camera for QR scan."));
    }
  }

  return (
    <section className="panel" aria-label="Devices and passkeys">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">Devices &amp; Passkeys</h2>
          <p className="panel-subtitle">
            Manage passkeys and approve new browser sessions
          </p>
        </div>
      </div>

      <div className="subsection">
        <h3 className="subsection-title">Enrolled Passkeys</h3>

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
                >
                  Remove
                </button>
              </li>
            ))}
          </ul>
        )}

        <form
          className="auth-form"
          onSubmit={(event) => void handleAddPasskey(event)}
        >
          <label className="field-label" htmlFor="new-passkey-label">
            Device Label (optional)
          </label>
          <input
            id="new-passkey-label"
            type="text"
            className="text-input"
            placeholder="e.g. MacBook Chrome"
            maxLength={48}
            value={passkeyLabel}
            onChange={(event) => setPasskeyLabel(event.target.value)}
            disabled={passkeyBusy}
          />
          <button
            type="submit"
            className="secondary-button"
            disabled={passkeyBusy}
          >
            {passkeyBusy ? "Enrolling passkey…" : "Add Passkey for This Browser"}
          </button>
        </form>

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

        {supportsBarcodeDetector && !scanning && (
          <button
            type="button"
            className="secondary-button"
            onClick={() => void handleStartScan()}
            disabled={linkBusy}
          >
            Scan QR with Camera
          </button>
        )}

        {scanning && (
          <div className="scanner-box">
            <video
              ref={videoRef}
              className="scanner-video"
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
          <label className="field-label" htmlFor="paste-link-code">
            Paste Link Code
          </label>
          <input
            id="paste-link-code"
            type="text"
            className="text-input mono-value"
            placeholder="pslink:v1:..."
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            value={pasteCode}
            onChange={(event) => setPasteCode(event.target.value)}
            disabled={linkBusy}
          />
          <button type="submit" className="secondary-button" disabled={linkBusy}>
            {linkBusy ? "Checking…" : "Verify Link Code"}
          </button>
        </form>

        {pendingApproval && (
          <div className="link-confirm-box" role="region" aria-label="Confirm device link">
            <p className="panel-subtitle">
              Confirm this 6-digit code matches your other browser:{" "}
              <strong className="verification-code">
                {pendingApproval.verificationCode}
              </strong>
            </p>
            <div className="button-row">
              <button
                type="button"
                className="primary-button"
                onClick={() => void handleApproveDevice()}
                disabled={linkBusy}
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
