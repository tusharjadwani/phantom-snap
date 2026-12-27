import type {
  SerializedAuthCredential,
  SerializedRegisterCredential,
} from "./../../lib/api";

interface PrfExtensionEvalJson {
  first: string;
  second?: string;
}

interface PrfExtensionInputJson {
  eval?: PrfExtensionEvalJson;
}

interface PrfExtensionOutputLike {
  enabled?: boolean;
  results?: {
    first?: BufferSource;
    second?: BufferSource;
  };
}

interface ClientExtensionResultsWithPrf {
  prf?: PrfExtensionOutputLike;
}

interface CredentialDescriptorJson {
  id: string;
  type: PublicKeyCredentialType;
  transports?: AuthenticatorTransport[];
}

export interface CreationOptionsJson {
  rp: PublicKeyCredentialRpEntity;
  user: {
    id: string;
    name: string;
    displayName: string;
  };
  challenge: string;
  pubKeyCredParams: PublicKeyCredentialParameters[];
  timeout?: number;
  excludeCredentials?: CredentialDescriptorJson[];
  authenticatorSelection?: AuthenticatorSelectionCriteria;
  attestation?: AttestationConveyancePreference;
  extensions?: {
    prf?: PrfExtensionInputJson;
    [key: string]: unknown;
  };
}

export interface RequestOptionsJson {
  challenge: string;
  timeout?: number;
  rpId?: string;
  allowCredentials?: CredentialDescriptorJson[];
  userVerification?: UserVerificationRequirement;
  extensions?: {
    prf?: PrfExtensionInputJson;
    [key: string]: unknown;
  };
}

export type WebAuthnDiagnosticStep =
  | "idle"
  | "api_start"
  | "browser_ceremony"
  | "api_finish"
  | "vault_unlock"
  | "done"
  | "error";

export interface WebAuthnDiagnostics {
  step: WebAuthnDiagnosticStep;
  httpStatus: number | null;
  allowCredentialsCount: number | null;
  prfRequested: boolean;
  prfEnabled: boolean;
  prfOutputReceived: boolean;
  prfRetriedWithoutExt: boolean;
  returnedExtensionKeys: string[];
  errorName: string | null;
  errorMessage: string | null;
}

export const INITIAL_WEBAUTHN_DIAGNOSTICS: WebAuthnDiagnostics = {
  step: "idle",
  httpStatus: null,
  allowCredentialsCount: null,
  prfRequested: false,
  prfEnabled: false,
  prfOutputReceived: false,
  prfRetriedWithoutExt: false,
  returnedExtensionKeys: [],
  errorName: null,
  errorMessage: null,
};

export interface PrfExtractionResult {
  prfBytes: Uint8Array | null;
  prfEnabled: boolean;
  returnedExtensionKeys: string[];
}

export interface RegistrationCeremonyResult extends PrfExtractionResult {
  credential: SerializedRegisterCredential;
  prfRequested: boolean;
  prfRetriedWithoutExt: boolean;
}

export interface AuthenticationCeremonyResult extends PrfExtractionResult {
  credential: SerializedAuthCredential;
  prfRequested: boolean;
  prfRetriedWithoutExt: boolean;
}

export class WebAuthnCeremonyError extends Error {
  readonly errorName: string;
  readonly prfRequested: boolean;
  readonly prfRetriedWithoutExt: boolean;

  constructor(
    errorName: string,
    displayMessage: string,
    prfRequested: boolean,
    prfRetriedWithoutExt: boolean,
  ) {
    super(displayMessage);
    this.name = errorName;
    this.errorName = errorName;
    this.prfRequested = prfRequested;
    this.prfRetriedWithoutExt = prfRetriedWithoutExt;
  }
}

interface PrfExtensionBinaryInput {
  eval?: {
    first: Uint8Array<ArrayBuffer>;
    second?: Uint8Array<ArrayBuffer>;
  };
}

interface ExtensionsWithPrf extends AuthenticationExtensionsClientInputs {
  prf?: PrfExtensionBinaryInput;
}

const DEFAULT_WEBAUTHN_TIMEOUT_MS = 60_000;
const MAX_WEBAUTHN_TIMEOUT_MS = 60_000;
const WEBAUTHN_TIMEOUT_GRACE_MS = 3_000;

let activeAbortController: AbortController | null = null;

/**
 * Aborts any in-flight WebAuthn ceremony so Chrome/Android Credential Manager
 * does not stay locked in `OperationError: A request is already pending`.
 */
export function abortPendingWebAuthn(): void {
  if (activeAbortController) {
    const controller = activeAbortController;
    activeAbortController = null;
    controller.abort();
  }
}

function clampTimeoutMs(timeoutMs?: number): number {
  if (typeof timeoutMs === "number" && Number.isFinite(timeoutMs) && timeoutMs > 0) {
    return Math.min(timeoutMs, MAX_WEBAUTHN_TIMEOUT_MS);
  }
  return DEFAULT_WEBAUTHN_TIMEOUT_MS;
}

/**
 * Encodes raw bytes as unpadded URL-safe Base64 (RFC 4648 §5).
 */
export function base64UrlEncode(input: ArrayBuffer | Uint8Array): string {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * Decodes an unpadded URL-safe Base64 string into a standalone Uint8Array.
 */
export function base64UrlDecode(value: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9\-_]*$/.test(value)) {
    throw new Error("Invalid base64url characters");
  }
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const paddingLength = (4 - (normalized.length % 4)) % 4;
  if (paddingLength === 3) {
    throw new Error("Invalid base64url length");
  }
  const padded = normalized + "=".repeat(paddingLength);
  const binary = atob(padded);
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function copyBufferSource(source: BufferSource): Uint8Array<ArrayBuffer> {
  const view =
    source instanceof ArrayBuffer
      ? new Uint8Array(source)
      : new Uint8Array(source.buffer, source.byteOffset, source.byteLength);
  const copy = new Uint8Array(new ArrayBuffer(view.byteLength));
  copy.set(view);
  return copy;
}

function convertPrfExtensionInput(
  prf: PrfExtensionInputJson | undefined,
): PrfExtensionBinaryInput | undefined {
  if (!prf || typeof prf !== "object") {
    return undefined;
  }

  if (!prf.eval?.first) {
    // Registration sends `prf: {}` so authenticators enable PRF without eval input.
    return {};
  }

  const evalInput: NonNullable<PrfExtensionBinaryInput["eval"]> = {
    first: base64UrlDecode(prf.eval.first),
  };

  if (typeof prf.eval.second === "string") {
    evalInput.second = base64UrlDecode(prf.eval.second);
  }

  return { eval: evalInput };
}

function convertCredentialDescriptors(
  descriptors?: CredentialDescriptorJson[],
  includeTransports = true,
): PublicKeyCredentialDescriptor[] | undefined {
  if (!Array.isArray(descriptors)) {
    return undefined;
  }
  return descriptors.map((descriptor) => {
    if (!descriptor || typeof descriptor.id !== "string" || descriptor.id.length === 0) {
      throw new Error("Invalid credential descriptor ID in WebAuthn challenge");
    }
    return {
      id: base64UrlDecode(descriptor.id),
      type: descriptor.type || "public-key",
      ...(includeTransports && descriptor.transports
        ? { transports: descriptor.transports }
        : {}),
    };
  });
}

/**
 * Converts `webauthn-rs` 0.5 registration challenge JSON into binary browser options.
 */
export function toPublicKeyCreationOptions(
  json: CreationOptionsJson,
): PublicKeyCredentialCreationOptions {
  const prf = convertPrfExtensionInput(json.extensions?.prf);
  const extensions: ExtensionsWithPrf | undefined = prf ? { prf } : undefined;

  return {
    rp: json.rp,
    user: {
      id: base64UrlDecode(json.user.id),
      name: json.user.name,
      displayName: json.user.displayName,
    },
    challenge: base64UrlDecode(json.challenge),
    pubKeyCredParams: json.pubKeyCredParams,
    timeout: clampTimeoutMs(json.timeout),
    ...(json.excludeCredentials
      ? {
          excludeCredentials: convertCredentialDescriptors(
            json.excludeCredentials,
            true,
          ),
        }
      : {}),
    ...(json.authenticatorSelection
      ? { authenticatorSelection: json.authenticatorSelection }
      : {}),
    ...(json.attestation ? { attestation: json.attestation } : {}),
    ...(extensions ? { extensions } : {}),
  };
}

/**
 * Converts `webauthn-rs` 0.5 authentication challenge JSON into binary browser options.
 *
 * Omits `transports` from `allowCredentials` so Android Credential Manager and
 * cross-provider passkeys do not silently skip matching credentials.
 */
export function toPublicKeyRequestOptions(
  json: RequestOptionsJson,
): PublicKeyCredentialRequestOptions {
  const prf = convertPrfExtensionInput(json.extensions?.prf);
  const extensions: ExtensionsWithPrf | undefined = prf ? { prf } : undefined;

  return {
    challenge: base64UrlDecode(json.challenge),
    timeout: clampTimeoutMs(json.timeout),
    ...(json.rpId ? { rpId: json.rpId } : {}),
    ...(json.allowCredentials
      ? {
          allowCredentials: convertCredentialDescriptors(
            json.allowCredentials,
            false,
          ),
        }
      : {}),
    ...(json.userVerification
      ? { userVerification: json.userVerification }
      : {}),
    ...(extensions ? { extensions } : {}),
  };
}

/**
 * Extracts WebAuthn Level 3 PRF output locally into a standalone Uint8Array copy.
 * Callers must transfer or zeroize the returned buffer immediately after use.
 * Records only returned extension key names (never values) for diagnostics.
 */
export function extractPrfResults(
  credential: Pick<PublicKeyCredential, "getClientExtensionResults">,
): PrfExtractionResult {
  const rawResults =
    typeof credential.getClientExtensionResults === "function"
      ? credential.getClientExtensionResults()
      : null;
  const returnedExtensionKeys =
    rawResults && typeof rawResults === "object"
      ? Object.keys(rawResults)
      : [];
  const results = rawResults as ClientExtensionResultsWithPrf | null;
  const prf = results?.prf;
  const prfEnabled = Boolean(prf?.enabled);
  const first = prf?.results?.first;

  if (!first) {
    return { prfBytes: null, prfEnabled, returnedExtensionKeys };
  }

  return {
    prfBytes: copyBufferSource(first),
    prfEnabled,
    returnedExtensionKeys,
  };
}

/**
 * Serializes a registration credential for `/api/v1/auth/register/finish`.
 * Zero-knowledge invariant: ALWAYS sends `extensions: {}` and strips all PRF data.
 */
export function serializeRegistrationCredential(
  credential: PublicKeyCredential,
  meta?: { prfRequested?: boolean; prfRetriedWithoutExt?: boolean },
): RegistrationCeremonyResult {
  const response = credential.response as AuthenticatorAttestationResponse;
  const { prfBytes, prfEnabled, returnedExtensionKeys } =
    extractPrfResults(credential);
  const rawTransports =
    typeof response.getTransports === "function"
      ? response.getTransports()
      : undefined;

  return {
    credential: {
      id: credential.id,
      rawId: base64UrlEncode(credential.rawId),
      type: "public-key",
      response: {
        attestationObject: base64UrlEncode(response.attestationObject),
        clientDataJSON: base64UrlEncode(response.clientDataJSON),
        ...(rawTransports && rawTransports.length > 0
          ? { transports: [...rawTransports] }
          : {}),
      },
      // NEVER transmit PRF output or extension data to the server.
      extensions: {},
    },
    prfBytes,
    prfEnabled,
    returnedExtensionKeys,
    prfRequested: Boolean(meta?.prfRequested),
    prfRetriedWithoutExt: Boolean(meta?.prfRetriedWithoutExt),
  };
}

/**
 * Serializes an authentication credential for `/api/v1/auth/login/finish`.
 * Zero-knowledge invariant: ALWAYS sends `extensions: {}` and strips all PRF data.
 */
export function serializeAuthenticationCredential(
  credential: PublicKeyCredential,
  meta?: { prfRequested?: boolean; prfRetriedWithoutExt?: boolean },
): AuthenticationCeremonyResult {
  const response = credential.response as AuthenticatorAssertionResponse;
  const { prfBytes, prfEnabled, returnedExtensionKeys } =
    extractPrfResults(credential);

  return {
    credential: {
      id: credential.id,
      rawId: base64UrlEncode(credential.rawId),
      type: "public-key",
      response: {
        authenticatorData: base64UrlEncode(response.authenticatorData),
        clientDataJSON: base64UrlEncode(response.clientDataJSON),
        signature: base64UrlEncode(response.signature),
        userHandle:
          response.userHandle && response.userHandle.byteLength > 0
            ? base64UrlEncode(response.userHandle)
            : null,
      },
      // NEVER transmit PRF output or extension data to the server.
      extensions: {},
    },
    prfBytes,
    prfEnabled,
    returnedExtensionKeys,
    prfRequested: Boolean(meta?.prfRequested),
    prfRetriedWithoutExt: Boolean(meta?.prfRetriedWithoutExt),
  };
}

function extractErrorName(error: unknown): string {
  if (
    typeof error === "object" &&
    error !== null &&
    "name" in error &&
    typeof (error as { name: unknown }).name === "string"
  ) {
    return (error as { name: string }).name.trim();
  }
  return "";
}

function defaultMessageForWebAuthnError(name: string, fallback: string): string {
  switch (name) {
    case "InvalidStateError":
      return "This authenticator is in an invalid state or already holds a conflicting passkey.";
    case "NotSupportedError":
      return "This browser or passkey provider does not support the requested WebAuthn feature.";
    case "TypeError":
      return "Invalid WebAuthn options were rejected by the browser.";
    case "NotAllowedError":
      return "The passkey request was cancelled, timed out, or denied by the device.";
    case "OperationError":
      return "A previous passkey request was still pending. It has been cancelled—please try again.";
    case "SecurityError":
      return "The passkey request was blocked due to an origin or RP ID mismatch.";
    case "TimeoutError":
      return "Passkey prompt timed out and was cancelled. Please try again.";
    default:
      return fallback;
  }
}

function formatWebAuthnError(
  error: unknown,
  fallback: string,
  prfRequested: boolean,
  prfRetriedWithoutExt: boolean,
): WebAuthnCeremonyError {
  if (error instanceof WebAuthnCeremonyError) {
    return error;
  }

  if (typeof error === "string" && error.trim().length > 0) {
    return new WebAuthnCeremonyError(
      "UnknownError",
      error.trim(),
      prfRequested,
      prfRetriedWithoutExt,
    );
  }

  if (
    typeof error === "object" &&
    error !== null &&
    ("name" in error || "message" in error)
  ) {
    const name = extractErrorName(error) || "UnknownError";
    const rawMessage =
      "message" in error &&
      typeof (error as { message: unknown }).message === "string"
        ? (error as { message: string }).message.trim()
        : "";
    const message =
      rawMessage || defaultMessageForWebAuthnError(name, fallback);
    return new WebAuthnCeremonyError(
      name,
      `${name}: ${message}`,
      prfRequested,
      prfRetriedWithoutExt,
    );
  }

  return new WebAuthnCeremonyError(
    "UnknownError",
    fallback,
    prfRequested,
    prfRetriedWithoutExt,
  );
}

function isPrfUnsupportedError(error: unknown): boolean {
  const name = extractErrorName(error);
  return (
    name === "NotSupportedError" ||
    name === "TypeError" ||
    name === "InvalidStateError"
  );
}

/**
 * Runs a WebAuthn browser call with a real AbortController signal so timeouts
 * and retries actually cancel the underlying OS/Credential Manager prompt.
 */
async function invokeWithAbortableTimeout<T>(
  operation: (signal: AbortSignal) => Promise<T>,
  timeoutMs: number | undefined,
  timeoutMessage: string,
): Promise<T> {
  // Always abort any leftover request before starting a new ceremony.
  abortPendingWebAuthn();

  const controller = new AbortController();
  activeAbortController = controller;
  let timedOut = false;

  const effectiveTimeoutMs =
    clampTimeoutMs(timeoutMs) + WEBAUTHN_TIMEOUT_GRACE_MS;

  let timerId: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      operation(controller.signal).catch((error: unknown) => {
        if (timedOut) {
          throw { name: "TimeoutError", message: timeoutMessage };
        }
        throw error;
      }),
      new Promise<never>((_, reject) => {
        timerId = setTimeout(() => {
          timedOut = true;
          controller.abort();
          reject({ name: "TimeoutError", message: timeoutMessage });
        }, effectiveTimeoutMs);
      }),
    ]);
  } finally {
    if (timerId !== undefined) {
      clearTimeout(timerId);
    }
    if (activeAbortController === controller) {
      activeAbortController = null;
    }
  }
}

export async function createPasskeyCredential(
  publicKeyJson: Record<string, unknown>,
): Promise<RegistrationCeremonyResult> {
  if (
    typeof navigator === "undefined" ||
    !navigator.credentials ||
    typeof navigator.credentials.create !== "function"
  ) {
    throw new WebAuthnCeremonyError(
      "NotSupportedError",
      "NotSupportedError: Passkeys are not supported in this browser.",
      false,
      false,
    );
  }

  const publicKey = toPublicKeyCreationOptions(
    publicKeyJson as unknown as CreationOptionsJson,
  );
  const prfRequested = Boolean(
    (publicKey.extensions as ExtensionsWithPrf | undefined)?.prf,
  );

  let credential: Credential | null;
  try {
    credential = await invokeWithAbortableTimeout(
      (signal) => navigator.credentials.create({ publicKey, signal }),
      publicKey.timeout,
      "Passkey registration timed out and was cancelled. Please try again.",
    );
  } catch (error: unknown) {
    throw formatWebAuthnError(
      error,
      "Passkey registration failed.",
      prfRequested,
      false,
    );
  }

  if (!(credential instanceof PublicKeyCredential)) {
    throw new WebAuthnCeremonyError(
      "NotAllowedError",
      "NotAllowedError: Passkey registration was cancelled or returned no credential.",
      prfRequested,
      false,
    );
  }

  return serializeRegistrationCredential(credential, {
    prfRequested,
    prfRetriedWithoutExt: false,
  });
}

export async function getPasskeyCredential(
  publicKeyJson: Record<string, unknown>,
): Promise<AuthenticationCeremonyResult> {
  if (
    typeof navigator === "undefined" ||
    !navigator.credentials ||
    typeof navigator.credentials.get !== "function"
  ) {
    throw new WebAuthnCeremonyError(
      "NotSupportedError",
      "NotSupportedError: Passkeys are not supported in this browser.",
      false,
      false,
    );
  }

  const publicKey = toPublicKeyRequestOptions(
    publicKeyJson as unknown as RequestOptionsJson,
  );
  const prfRequested = Boolean(
    (publicKey.extensions as ExtensionsWithPrf | undefined)?.prf,
  );
  let prfRetriedWithoutExt = false;

  let credential: Credential | null;
  try {
    credential = await invokeWithAbortableTimeout(
      (signal) => navigator.credentials.get({ publicKey, signal }),
      publicKey.timeout,
      "Passkey prompt timed out and was cancelled. Please try again.",
    );
  } catch (error: unknown) {
    if (prfRequested && isPrfUnsupportedError(error)) {
      prfRetriedWithoutExt = true;
      const publicKeyWithoutExtensions: PublicKeyCredentialRequestOptions = {
        ...publicKey,
      };
      delete publicKeyWithoutExtensions.extensions;

      try {
        credential = await invokeWithAbortableTimeout(
          (signal) =>
            navigator.credentials.get({
              publicKey: publicKeyWithoutExtensions,
              signal,
            }),
          publicKeyWithoutExtensions.timeout,
          "Passkey prompt timed out and was cancelled. Please try again.",
        );
      } catch (retryError: unknown) {
        throw formatWebAuthnError(
          retryError,
          "Passkey sign-in failed.",
          prfRequested,
          true,
        );
      }
    } else {
      throw formatWebAuthnError(
        error,
        "Passkey sign-in failed.",
        prfRequested,
        false,
      );
    }
  }

  if (!(credential instanceof PublicKeyCredential)) {
    throw new WebAuthnCeremonyError(
      "NotAllowedError",
      "NotAllowedError: Passkey sign-in was cancelled or returned no credential.",
      prfRequested,
      prfRetriedWithoutExt,
    );
  }

  return serializeAuthenticationCredential(credential, {
    prfRequested,
    prfRetriedWithoutExt,
  });
}
