export const LINK_PAYLOAD_PREFIX = "pslink:v1:";
const URL_SAFE_SEGMENT_PATTERN = /^[A-Za-z0-9_-]{16,128}$/;
const PAIRING_CODE_PATTERN = /^[23456789ABCDEFGHJKMNPQRSTVWXYZ]{8}$/;

export interface ParsedLinkPayload {
  linkId: string;
  approveCode: string;
}

/**
 * Encodes a QR / copyable device-link payload containing ONLY `link_id` and `approve_code`.
 * `poll_secret` MUST never be included here.
 */
export function encodeLinkPayload(linkId: string, approveCode: string): string {
  return `${LINK_PAYLOAD_PREFIX}${linkId}:${approveCode}`;
}

/**
 * Strictly parses a `pslink:v1:<link_id>:<approve_code>` payload.
 */
export function parseLinkPayload(raw: string): ParsedLinkPayload | null {
  const trimmed = raw.trim();
  if (!trimmed.startsWith(LINK_PAYLOAD_PREFIX)) {
    return null;
  }

  const parts = trimmed.split(":");
  if (parts.length !== 4) {
    return null;
  }

  const [, , linkId, approveCode] = parts;
  if (
    !URL_SAFE_SEGMENT_PATTERN.test(linkId) ||
    !URL_SAFE_SEGMENT_PATTERN.test(approveCode)
  ) {
    return null;
  }

  return { linkId, approveCode };
}

/**
 * Normalizes and validates an 8-character pairing code (`XXXX-XXXX` or `XXXXXXXX`,
 * case-insensitive, excluding ambiguous characters `0, 1, I, L, O, U`).
 * Returns formatted `XXXX-XXXX` on success, or `null` if invalid.
 */
export function parsePairingCode(raw: string): string | null {
  const cleaned = raw.trim().replace(/[-\s]+/g, "").toUpperCase();
  if (!PAIRING_CODE_PATTERN.test(cleaned)) {
    return null;
  }
  return `${cleaned.slice(0, 4)}-${cleaned.slice(4)}`;
}
