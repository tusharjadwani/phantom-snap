import { useCallback, useEffect, useRef, useState } from "react";
import {
  ApiError,
  pollDeviceLink,
  startDeviceLink,
  type AuthUser,
  type DeviceLinkStartResponse,
} from "../../lib/api";
import { encodeLinkPayload } from "./linkPayload";
import { QrCodeSvg } from "./QrCodeSvg";

export interface DeviceLinkPanelProps {
  onLinked: (user: AuthUser) => void;
}

const POLL_INTERVAL_MS = 2_000;

function getErrorText(error: unknown, fallback: string): string {
  if (error instanceof ApiError) {
    return error.message;
  }
  if (error instanceof Error && error.message.trim().length > 0) {
    return error.message;
  }
  return fallback;
}

export function DeviceLinkPanel({ onLinked }: DeviceLinkPanelProps) {
  const [link, setLink] = useState<DeviceLinkStartResponse | null>(null);
  const [remainingSecs, setRemainingSecs] = useState(0);
  const [loading, setLoading] = useState(true);
  const [expired, setExpired] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedPairing, setCopiedPairing] = useState(false);
  const [copiedFull, setCopiedFull] = useState(false);

  const onLinkedRef = useRef(onLinked);
  onLinkedRef.current = onLinked;

  const sessionCounterRef = useRef(0);
  const pollInFlightRef = useRef(false);

  const startNewLink = useCallback(async () => {
    const currentSession = ++sessionCounterRef.current;
    pollInFlightRef.current = false;
    setLoading(true);
    setError(null);
    setExpired(false);
    setCopiedPairing(false);
    setCopiedFull(false);
    setLink(null);

    try {
      const created = await startDeviceLink();
      if (sessionCounterRef.current !== currentSession) {
        return;
      }
      setLink(created);
      setRemainingSecs(created.expires_in_secs);
    } catch (err: unknown) {
      if (sessionCounterRef.current !== currentSession) {
        return;
      }
      setError(getErrorText(err, "Failed to start device link request."));
    } finally {
      if (sessionCounterRef.current === currentSession) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void startNewLink();
    return () => {
      sessionCounterRef.current += 1;
      pollInFlightRef.current = false;
      setLink(null);
    };
  }, [startNewLink]);

  useEffect(() => {
    if (!link || expired) {
      return;
    }

    const countdownId = window.setInterval(() => {
      setRemainingSecs((prev) => {
        if (prev <= 1) {
          setExpired(true);
          setLink(null);
          return 0;
        }
        return prev - 1;
      });
    }, 1_000);

    return () => {
      window.clearInterval(countdownId);
    };
  }, [link, expired]);

  useEffect(() => {
    if (!link || expired) {
      return;
    }

    let cancelled = false;
    const { link_id: linkId, poll_secret: pollSecret } = link;

    const pollId = window.setInterval(() => {
      if (cancelled || pollInFlightRef.current) {
        return;
      }
      pollInFlightRef.current = true;
      void (async () => {
        try {
          const result = await pollDeviceLink(linkId, pollSecret);
          if (cancelled) {
            return;
          }
          if (result.status === "approved" && result.user) {
            cancelled = true;
            window.clearInterval(pollId);
            // Clear link secrets from component state immediately on approval.
            setLink(null);
            setRemainingSecs(0);
            onLinkedRef.current(result.user);
          }
        } catch (err: unknown) {
          if (cancelled) {
            return;
          }
          if (err instanceof ApiError && err.status === 400) {
            cancelled = true;
            window.clearInterval(pollId);
            setExpired(true);
            setLink(null);
            setRemainingSecs(0);
            setError("Link code expired. Refresh to generate a new code.");
          }
        } finally {
          pollInFlightRef.current = false;
        }
      })();
    }, POLL_INTERVAL_MS);

    return () => {
      cancelled = true;
      pollInFlightRef.current = false;
      window.clearInterval(pollId);
    };
  }, [link, expired]);

  const qrPayload = link ? encodeLinkPayload(link.link_id, link.approve_code) : null;

  async function handleCopyPairingCode() {
    if (!link?.pairing_code) {
      return;
    }
    try {
      await navigator.clipboard.writeText(link.pairing_code);
      setCopiedPairing(true);
      window.setTimeout(() => setCopiedPairing(false), 2_000);
    } catch {
      setError("Could not copy automatically. Please copy the code manually.");
    }
  }

  async function handleCopyFullCode() {
    if (!qrPayload) {
      return;
    }
    try {
      await navigator.clipboard.writeText(qrPayload);
      setCopiedFull(true);
      window.setTimeout(() => setCopiedFull(false), 2_000);
    } catch {
      setError("Could not copy automatically. Please copy the code manually.");
    }
  }

  return (
    <div className="device-link-panel">
      <p className="field-hint">
        Open PhantomSnap on any signed-in device, go to{" "}
        <strong>Devices &amp; Passkeys</strong>, and scan this QR code or type
        the 8-character pairing code below.
      </p>

      {loading && <p className="panel-subtitle">Generating secure link code…</p>}

      {link && qrPayload && !expired && (
        <div className="qr-section">
          <div className="qr-frame">
            <QrCodeSvg value={qrPayload} label="Scan to link this device" />
          </div>

          <div className="verification-box">
            <span className="meta-label">
              Pairing Code (type on your signed-in device)
            </span>
            <strong className="pairing-code-value" aria-label="Pairing code">
              {link.pairing_code}
            </strong>
          </div>

          <div className="verification-box">
            <span className="meta-label">
              Verification Code (confirm both screens match)
            </span>
            <strong className="verification-code" aria-label="Verification code">
              {link.verification_code}
            </strong>
            <span className="field-hint">Expires in {remainingSecs}s</span>
          </div>

          <div className="button-row">
            <button
              type="button"
              className="secondary-button"
              onClick={() => void handleCopyPairingCode()}
            >
              {copiedPairing ? "Copied!" : "Copy Pairing Code"}
            </button>
            <button
              type="button"
              className="ghost-button"
              onClick={() => void startNewLink()}
            >
              Refresh Code
            </button>
          </div>

          <button
            type="button"
            className="ghost-button"
            onClick={() => void handleCopyFullCode()}
          >
            {copiedFull ? "Full Link Code Copied!" : "Copy Full Link Code"}
          </button>
        </div>
      )}

      {expired && !loading && (
        <div className="stack-actions">
          <p className="panel-notice" role="status">
            This link code has expired.
          </p>
          <button
            type="button"
            className="primary-button"
            onClick={() => void startNewLink()}
          >
            Refresh Code
          </button>
        </div>
      )}

      {error && (
        <p className="form-error" role="alert">
          {error}
        </p>
      )}
    </div>
  );
}
