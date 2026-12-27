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

export interface PrfExtractionResult {
  prfBytes: Uint8Array | null;
  prfEnabled: boolean;
}

export interface RegistrationCeremonyResult extends PrfExtractionResult {
  credential: SerializedRegisterCredential;
}

export interface AuthenticationCeremonyResult extends PrfExtractionResult {
  credential: SerializedAuthCredential;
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
  if (!descriptors) {
    return undefined;
  }
  return descriptors.map((descriptor) => ({
    id: base64UrlDecode(descriptor.id),
    type: descriptor.type,
    ...(includeTransports && descriptor.transports
      ? { transports: descriptor.transports }
      : {}),
  }));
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
    ...(json.timeout !== undefined ? { timeout: json.timeout } : {}),
    ...(json.excludeCredentials
      ? { excludeCredentials: convertCredentialDescriptors(json.excludeCredentials, true) }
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
    ...(json.timeout !== undefined ? { timeout: json.timeout } : {}),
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
 */
export function extractPrfResults(
  credential: Pick<PublicKeyCredential, "getClientExtensionResults">,
): PrfExtractionResult {
  const results = credential.getClientExtensionResults() as ClientExtensionResultsWithPrf;
  const prf = results?.prf;
  const prfEnabled = Boolean(prf?.enabled);
  const first = prf?.results?.first;

  if (!first) {
    return { prfBytes: null, prfEnabled };
  }

  return {
    prfBytes: copyBufferSource(first),
    prfEnabled,
  };
}

/**
 * Serializes a registration credential for `/api/v1/auth/register/finish`.
 * Zero-knowledge invariant: ALWAYS sends `extensions: {}` and strips all PRF data.
 */
export function serializeRegistrationCredential(
  credential: PublicKeyCredential,
): RegistrationCeremonyResult {
  const response = credential.response as AuthenticatorAttestationResponse;
  const { prfBytes, prfEnabled } = extractPrfResults(credential);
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
  };
}

/**
 * Serializes an authentication credential for `/api/v1/auth/login/finish`.
 * Zero-knowledge invariant: ALWAYS sends `extensions: {}` and strips all PRF data.
 */
export function serializeAuthenticationCredential(
  credential: PublicKeyCredential,
): AuthenticationCeremonyResult {
  const response = credential.response as AuthenticatorAssertionResponse;
  const { prfBytes, prfEnabled } = extractPrfResults(credential);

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
  };
}

const DEFAULT_WEBAUTHN_TIMEOUT_MS = 120_000;
const WEBAUTHN_TIMEOUT_GRACE_MS = 5_000;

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

function formatWebAuthnError(error: unknown, fallback: string): Error {
  if (
    typeof error === "object" &&
    error !== null &&
    ("name" in error || "message" in error)
  ) {
    const name = extractErrorName(error);
    const message =
      "message" in error && typeof (error as { message: unknown }).message === "string"
        ? (error as { message: string }).message.trim()
        : "";
    if (name && message) {
      return new Error(`${name}: ${message}`);
    }
    if (name) {
      return new Error(name);
    }
    if (message) {
      return new Error(message);
    }
  }
  return new Error(fallback);
}

function isPrfUnsupportedError(error: unknown): boolean {
  const name = extractErrorName(error);
  return name === "NotSupportedError" || name === "TypeError";
}

async function invokeWithTimeout<T>(
  operation: () => Promise<T>,
  timeoutMs: number | undefined,
  timeoutMessage: string,
): Promise<T> {
  const effectiveTimeoutMs =
    (timeoutMs && timeoutMs > 0 ? timeoutMs : DEFAULT_WEBAUTHN_TIMEOUT_MS) +
    WEBAUTHN_TIMEOUT_GRACE_MS;

  let timerId: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      operation(),
      new Promise<never>((_, reject) => {
        timerId = setTimeout(() => {
          reject(new Error(`TimeoutError: ${timeoutMessage}`));
        }, effectiveTimeoutMs);
      }),
    ]);
  } finally {
    if (timerId !== undefined) {
      clearTimeout(timerId);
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
    throw new Error("Passkeys are not supported in this browser.");
  }

  const publicKey = toPublicKeyCreationOptions(
    publicKeyJson as unknown as CreationOptionsJson,
  );

  let credential: Credential | null;
  try {
    credential = await invokeWithTimeout(
      () => navigator.credentials.create({ publicKey }),
      publicKey.timeout,
      "Passkey registration timed out. Please try again.",
    );
  } catch (error: unknown) {
    throw formatWebAuthnError(error, "Passkey registration failed.");
  }

  if (!(credential instanceof PublicKeyCredential)) {
    throw new Error("Passkey registration was cancelled or failed.");
  }

  return serializeRegistrationCredential(credential);
}

export async function getPasskeyCredential(
  publicKeyJson: Record<string, unknown>,
): Promise<AuthenticationCeremonyResult> {
  if (
    typeof navigator === "undefined" ||
    !navigator.credentials ||
    typeof navigator.credentials.get !== "function"
  ) {
    throw new Error("Passkeys are not supported in this browser.");
  }

  const publicKey = toPublicKeyRequestOptions(
    publicKeyJson as unknown as RequestOptionsJson,
  );
  const hasPrfExtension = Boolean(
    (publicKey.extensions as ExtensionsWithPrf | undefined)?.prf,
  );

  let credential: Credential | null;
  try {
    credential = await invokeWithTimeout(
      () => navigator.credentials.get({ publicKey }),
      publicKey.timeout,
      "Passkey prompt timed out. Please try again.",
    );
  } catch (error: unknown) {
    if (hasPrfExtension && isPrfUnsupportedError(error)) {
      const publicKeyWithoutExtensions: PublicKeyCredentialRequestOptions = {
        ...publicKey,
      };
      delete publicKeyWithoutExtensions.extensions;

      try {
        credential = await invokeWithTimeout(
          () => navigator.credentials.get({ publicKey: publicKeyWithoutExtensions }),
          publicKeyWithoutExtensions.timeout,
          "Passkey prompt timed out. Please try again.",
        );
      } catch (retryError: unknown) {
        throw formatWebAuthnError(retryError, "Passkey sign-in failed.");
      }
    } else {
      throw formatWebAuthnError(error, "Passkey sign-in failed.");
    }
  }

  if (!(credential instanceof PublicKeyCredential)) {
    throw new Error("Passkey sign-in was cancelled or failed.");
  }

  return serializeAuthenticationCredential(credential);
}
