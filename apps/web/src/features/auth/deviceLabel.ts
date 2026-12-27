/**
 * Detects a human-friendly default passkey label from `navigator.userAgent`.
 * Falls back to `"This Browser"` when OS or browser cannot be identified.
 */
export function detectDefaultDeviceLabel(userAgent?: string): string {
  const ua =
    userAgent ?? (typeof navigator !== "undefined" ? navigator.userAgent : "");
  if (!ua) {
    return "This Browser";
  }

  let browser = "";
  if (/Edg\//.test(ua) || /EdgA\//.test(ua) || /EdgiOS\//.test(ua)) {
    browser = "Edge";
  } else if (/OPR\//.test(ua) || /Opera\//.test(ua)) {
    browser = "Opera";
  } else if (/Firefox\//.test(ua) || /FxiOS\//.test(ua)) {
    browser = "Firefox";
  } else if (/Chrome\//.test(ua) || /CriOS\//.test(ua)) {
    browser = "Chrome";
  } else if (/Safari\//.test(ua)) {
    browser = "Safari";
  }

  let os = "";
  if (/Android/i.test(ua)) {
    os = "Android";
  } else if (/iPhone|iPad|iPod/i.test(ua)) {
    os = "iOS";
  } else if (/Windows/i.test(ua)) {
    os = "Windows";
  } else if (/Macintosh|Mac OS X/i.test(ua)) {
    os = "macOS";
  } else if (/CrOS/i.test(ua)) {
    os = "ChromeOS";
  } else if (/Linux/i.test(ua)) {
    os = "Linux";
  }

  if (browser && os) {
    return `${browser} on ${os}`;
  }
  if (browser) {
    return browser;
  }
  if (os) {
    return `Browser on ${os}`;
  }
  return "This Browser";
}

/**
 * Checks whether an error represents a WebAuthn `InvalidStateError`
 * (credential already registered on this authenticator/browser).
 */
export function isInvalidStateError(error: unknown): boolean {
  if (typeof DOMException !== "undefined" && error instanceof DOMException) {
    return error.name === "InvalidStateError";
  }
  if (error instanceof Error) {
    return (
      error.name === "InvalidStateError" ||
      error.message.includes("InvalidStateError")
    );
  }
  if (typeof error === "string") {
    return error.includes("InvalidStateError");
  }
  return false;
}
