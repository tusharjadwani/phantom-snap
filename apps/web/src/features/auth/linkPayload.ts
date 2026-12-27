export const LINK_PAYLOAD_PREFIX = "pslink:v1:";
const URL_SAFE_SEGMENT_PATTERN = /^[A-Za-z0-9_-]{16,128}$/;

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
