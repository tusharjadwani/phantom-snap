export interface TrustedScriptURL {
  toString(): string;
}

interface TrustedTypePolicyLike {
  createScriptURL(input: string): TrustedScriptURL;
}

interface TrustedTypePolicyFactoryLike {
  createPolicy(
    policyName: string,
    policyOptions: {
      createScriptURL: (input: string) => string;
    },
  ): TrustedTypePolicyLike;
}

type GlobalWithTrustedTypes = typeof globalThis & {
  trustedTypes?: TrustedTypePolicyFactoryLike;
};

const WORKER_POLICY_NAME = "phantom-worker";

let cachedFactory: TrustedTypePolicyFactoryLike | null = null;
let cachedPolicy: TrustedTypePolicyLike | null = null;

function validateSameOriginWorkerUrl(rawUrl: string): string {
  if (typeof rawUrl !== "string" || rawUrl.trim().length === 0) {
    throw new TypeError("Worker URL must be a non-empty string");
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl, window.location.origin);
  } catch {
    throw new TypeError(`Invalid worker URL: ${rawUrl}`);
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new TypeError(
      `Blocked worker URL with disallowed protocol: ${parsed.protocol}`,
    );
  }

  if (parsed.origin !== window.location.origin) {
    throw new TypeError(`Blocked cross-origin worker URL: ${parsed.origin}`);
  }

  return parsed.href;
}

function getWorkerPolicy(
  factory: TrustedTypePolicyFactoryLike,
): TrustedTypePolicyLike {
  if (cachedFactory !== factory || !cachedPolicy) {
    cachedPolicy = factory.createPolicy(WORKER_POLICY_NAME, {
      createScriptURL: validateSameOriginWorkerUrl,
    });
    cachedFactory = factory;
  }
  return cachedPolicy;
}

/**
 * Validates that a worker URL is same-origin http(s) and wraps it in the
 * named `"phantom-worker"` Trusted Types policy when supported.
 */
export function toTrustedWorkerUrl(rawUrl: string): TrustedScriptURL | string {
  const ttFactory = (globalThis as GlobalWithTrustedTypes).trustedTypes;
  if (ttFactory) {
    const policy = getWorkerPolicy(ttFactory);
    return policy.createScriptURL(rawUrl);
  }
  return validateSameOriginWorkerUrl(rawUrl);
}
