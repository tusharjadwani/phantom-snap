export interface AuthUser {
  id: string;
  username: string;
  tier: string;
}

export interface ApiErrorBody {
  error?: unknown;
}

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

export interface WebAuthnChallengeResponse<TPublicKey = Record<string, unknown>> {
  challenge_id: string;
  publicKey: TPublicKey;
}

export interface SerializedRegisterCredential {
  id: string;
  rawId: string;
  type: "public-key";
  response: {
    attestationObject: string;
    clientDataJSON: string;
    transports?: string[];
  };
  extensions: Record<string, never>;
}

export interface SerializedAuthCredential {
  id: string;
  rawId: string;
  type: "public-key";
  response: {
    authenticatorData: string;
    clientDataJSON: string;
    signature: string;
    userHandle: string | null;
  };
  extensions: Record<string, never>;
}

async function parseErrorMessage(response: Response): Promise<string> {
  try {
    const contentType = response.headers?.get("content-type") ?? "";
    if (contentType.includes("application/json")) {
      const body = (await response.json()) as ApiErrorBody;
      if (typeof body.error === "string" && body.error.trim().length > 0) {
        return body.error;
      }
    }
  } catch {
    // Fall back to HTTP status message when error body is empty or non-JSON.
  }

  return response.statusText || `HTTP ${response.status}`;
}

async function apiRequest<T>(
  path: string,
  options: {
    method: "GET" | "POST" | "DELETE";
    body?: unknown;
  },
): Promise<T> {
  const init: RequestInit = {
    method: options.method,
    credentials: "include",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/json",
    },
  };

  if (options.body !== undefined) {
    init.body = JSON.stringify(options.body);
  }

  const response = await fetch(path, init);

  if (!response.ok) {
    const message = await parseErrorMessage(response);
    throw new ApiError(response.status, message);
  }

  if (response.status === 204) {
    return undefined as T;
  }

  return (await response.json()) as T;
}

export interface PasskeySummary {
  credential_id: string;
  label: string;
  created_at: string;
}

export interface DeviceLinkStartResponse {
  link_id: string;
  poll_secret: string;
  approve_code: string;
  pairing_code: string;
  expires_in_secs: number;
}

export interface DeviceLinkInspectResponse {
  pairing_code: string;
  expires_in_secs: number;
}

export interface DeviceLinkPollResponse {
  status: "pending" | "approved" | string;
  user: AuthUser | null;
}

export function getMe(): Promise<AuthUser> {
  return apiRequest<AuthUser>("/api/v1/auth/me", { method: "GET" });
}

export function registerStart(
  username: string,
): Promise<WebAuthnChallengeResponse> {
  return apiRequest<WebAuthnChallengeResponse>("/api/v1/auth/register/start", {
    method: "POST",
    body: { username },
  });
}

export function registerFinish(
  challengeId: string,
  credential: SerializedRegisterCredential,
): Promise<AuthUser> {
  return apiRequest<AuthUser>("/api/v1/auth/register/finish", {
    method: "POST",
    body: { challenge_id: challengeId, credential },
  });
}

export function loginStart(
  username: string,
): Promise<WebAuthnChallengeResponse> {
  return apiRequest<WebAuthnChallengeResponse>("/api/v1/auth/login/start", {
    method: "POST",
    body: { username },
  });
}

export function loginFinish(
  challengeId: string,
  credential: SerializedAuthCredential,
): Promise<AuthUser> {
  return apiRequest<AuthUser>("/api/v1/auth/login/finish", {
    method: "POST",
    body: { challenge_id: challengeId, credential },
  });
}

export function logout(): Promise<void> {
  return apiRequest<void>("/api/v1/auth/logout", { method: "POST" });
}

export function startDeviceLink(): Promise<DeviceLinkStartResponse> {
  return apiRequest<DeviceLinkStartResponse>("/api/v1/auth/link/start", {
    method: "POST",
  });
}

export function inspectDeviceLink(
  linkId: string,
  approveCode: string,
): Promise<DeviceLinkInspectResponse> {
  return apiRequest<DeviceLinkInspectResponse>("/api/v1/auth/link/inspect", {
    method: "POST",
    body: { link_id: linkId, approve_code: approveCode },
  });
}

export function approveDeviceLink(
  linkId: string,
  approveCode: string,
): Promise<void> {
  return apiRequest<void>("/api/v1/auth/link/approve", {
    method: "POST",
    body: { link_id: linkId, approve_code: approveCode },
  });
}

export function inspectDeviceLinkCode(
  pairingCode: string,
): Promise<DeviceLinkInspectResponse> {
  return apiRequest<DeviceLinkInspectResponse>(
    "/api/v1/auth/link/inspect-code",
    {
      method: "POST",
      body: { pairing_code: pairingCode },
    },
  );
}

export function approveDeviceLinkCode(pairingCode: string): Promise<void> {
  return apiRequest<void>("/api/v1/auth/link/approve-code", {
    method: "POST",
    body: { pairing_code: pairingCode },
  });
}

export function pollDeviceLink(
  linkId: string,
  pollSecret: string,
): Promise<DeviceLinkPollResponse> {
  return apiRequest<DeviceLinkPollResponse>("/api/v1/auth/link/poll", {
    method: "POST",
    body: { link_id: linkId, poll_secret: pollSecret },
  });
}

export function listPasskeys(): Promise<PasskeySummary[]> {
  return apiRequest<PasskeySummary[]>("/api/v1/auth/passkeys", {
    method: "GET",
  });
}

export function addPasskeyStart(
  label?: string,
): Promise<WebAuthnChallengeResponse> {
  const trimmed = label?.trim();
  return apiRequest<WebAuthnChallengeResponse>(
    "/api/v1/auth/passkeys/add/start",
    {
      method: "POST",
      body: { label: trimmed ? trimmed : null },
    },
  );
}

export function addPasskeyFinish(
  challengeId: string,
  credential: SerializedRegisterCredential,
): Promise<PasskeySummary> {
  return apiRequest<PasskeySummary>("/api/v1/auth/passkeys/add/finish", {
    method: "POST",
    body: { challenge_id: challengeId, credential },
  });
}

export function deletePasskey(credentialId: string): Promise<void> {
  return apiRequest<void>(
    `/api/v1/auth/passkeys/${encodeURIComponent(credentialId)}`,
    { method: "DELETE" },
  );
}

export interface VaultKeySlotDto {
  slot_id: string;
  kdf: "pin-argon2id-wasm" | "webauthn-prf";
  credential_id: string | null;
  salt_b64: string;
  iv_b64: string;
  wrapped_key_b64: string;
  created_at: string | null;
}

export interface VaultSlotsResponse {
  configured: boolean;
  slots: VaultKeySlotDto[];
}

export function getVaultSlots(): Promise<VaultSlotsResponse> {
  return apiRequest<VaultSlotsResponse>("/api/v1/vault/slots", {
    method: "GET",
  });
}

export function initVault(slots: VaultKeySlotDto[]): Promise<VaultSlotsResponse> {
  return apiRequest<VaultSlotsResponse>("/api/v1/vault/init", {
    method: "POST",
    body: { slots },
  });
}

export function upsertVaultSlot(slot: VaultKeySlotDto): Promise<VaultKeySlotDto> {
  return apiRequest<VaultKeySlotDto>("/api/v1/vault/slots", {
    method: "POST",
    body: slot,
  });
}
