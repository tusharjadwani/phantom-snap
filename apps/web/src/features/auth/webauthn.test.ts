import { afterEach, describe, expect, it, vi } from "vitest";
import {
  base64UrlDecode,
  base64UrlEncode,
  getPasskeyCredential,
  serializeAuthenticationCredential,
  serializeRegistrationCredential,
  toPublicKeyCreationOptions,
  toPublicKeyRequestOptions,
} from "./webauthn";

describe("webauthn helpers", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it("round-trips bytes through unpadded base64url encoding", () => {
    const sample = new Uint8Array([0, 1, 2, 251, 252, 253, 254, 255]);
    const encoded = base64UrlEncode(sample);

    expect(encoded).not.toContain("+");
    expect(encoded).not.toContain("/");
    expect(encoded).not.toContain("=");
    expect(Array.from(base64UrlDecode(encoded))).toEqual(Array.from(sample));
  });

  it("rejects invalid base64url input", () => {
    expect(() => base64UrlDecode("bad+chars/==")).toThrow("Invalid base64url");
    expect(() => base64UrlDecode("a")).toThrow("Invalid base64url length");
  });

  it("preserves empty prf: {} capability request on toPublicKeyCreationOptions", () => {
    const options = toPublicKeyCreationOptions({
      rp: { name: "PhantomSnap", id: "localhost" },
      user: {
        id: base64UrlEncode(new Uint8Array([1, 2, 3, 4])),
        name: "alice_01",
        displayName: "alice_01",
      },
      challenge: base64UrlEncode(new Uint8Array([10, 20, 30, 40])),
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      extensions: {
        prf: {},
      },
    });

    expect(options.extensions).toEqual({ prf: {} });
  });

  it("converts webauthn-rs creation options including PRF eval salt", () => {
    const challenge = new Uint8Array([10, 20, 30, 40]);
    const userId = new Uint8Array([1, 2, 3, 4]);
    const excludedId = new Uint8Array([9, 8, 7]);
    const prfSalt = new TextEncoder().encode("phantom-snap-vault-v1");

    const options = toPublicKeyCreationOptions({
      rp: { name: "PhantomSnap", id: "localhost" },
      user: {
        id: base64UrlEncode(userId),
        name: "alice_01",
        displayName: "alice_01",
      },
      challenge: base64UrlEncode(challenge),
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      excludeCredentials: [
        {
          id: base64UrlEncode(excludedId),
          type: "public-key",
          transports: ["internal"],
        },
      ],
      extensions: {
        prf: {
          eval: {
            first: base64UrlEncode(prfSalt),
          },
        },
      },
    });

    expect(Array.from(new Uint8Array(options.challenge as ArrayBuffer))).toEqual(
      Array.from(challenge),
    );
    expect(Array.from(new Uint8Array(options.user.id as ArrayBuffer))).toEqual(
      Array.from(userId),
    );
    expect(options.excludeCredentials).toHaveLength(1);
    expect(
      Array.from(
        new Uint8Array(options.excludeCredentials![0].id as ArrayBuffer),
      ),
    ).toEqual(Array.from(excludedId));
    expect(options.excludeCredentials![0].transports).toEqual(["internal"]);

    const prfExt = (
      options.extensions as { prf?: { eval?: { first?: Uint8Array } } }
    )?.prf;
    expect(Array.from(prfExt!.eval!.first!)).toEqual(Array.from(prfSalt));
  });

  it("converts webauthn-rs request options and omits transports from allowCredentials", () => {
    const challenge = new Uint8Array([5, 6, 7, 8]);
    const allowedId = new Uint8Array([42, 43, 44]);
    const prfSalt = new TextEncoder().encode("phantom-snap-vault-v1");

    const options = toPublicKeyRequestOptions({
      challenge: base64UrlEncode(challenge),
      rpId: "localhost",
      allowCredentials: [
        {
          id: base64UrlEncode(allowedId),
          type: "public-key",
          transports: ["internal", "hybrid"],
        },
      ],
      extensions: {
        prf: {
          eval: {
            first: base64UrlEncode(prfSalt),
          },
        },
      },
    });

    expect(Array.from(new Uint8Array(options.challenge as ArrayBuffer))).toEqual(
      Array.from(challenge),
    );
    expect(options.allowCredentials).toHaveLength(1);
    expect(
      Array.from(new Uint8Array(options.allowCredentials![0].id as ArrayBuffer)),
    ).toEqual(Array.from(allowedId));
    expect("transports" in options.allowCredentials![0]).toBe(false);
    expect(Object.keys(options.allowCredentials![0]).sort()).toEqual([
      "id",
      "type",
    ]);

    const prfExt = (
      options.extensions as { prf?: { eval?: { first?: Uint8Array } } }
    )?.prf;
    expect(Array.from(prfExt!.eval!.first!)).toEqual(Array.from(prfSalt));
  });

  it("retries get() once without extensions when NotSupportedError is thrown for PRF", async () => {
    class FakePublicKeyCredential {
      id = "cred-retry";
      rawId = new Uint8Array([1, 2, 3]).buffer;
      type = "public-key";
      response = {
        authenticatorData: new Uint8Array([10, 11]).buffer,
        clientDataJSON: new Uint8Array([12, 13]).buffer,
        signature: new Uint8Array([14, 15]).buffer,
        userHandle: new Uint8Array([16, 17]).buffer,
      };
      getClientExtensionResults() {
        return {};
      }
    }

    vi.stubGlobal("PublicKeyCredential", FakePublicKeyCredential);
    const getMock = vi
      .fn()
      .mockRejectedValueOnce(new DOMException("PRF not supported", "NotSupportedError"))
      .mockResolvedValueOnce(new FakePublicKeyCredential());

    Object.defineProperty(navigator, "credentials", {
      value: { get: getMock },
      configurable: true,
    });

    const result = await getPasskeyCredential({
      challenge: base64UrlEncode(new Uint8Array([5, 6, 7, 8])),
      rpId: "phantom-snap.pages.dev",
      extensions: {
        prf: {
          eval: {
            first: base64UrlEncode(new TextEncoder().encode("phantom-snap-vault-v1")),
          },
        },
      },
    });

    expect(getMock).toHaveBeenCalledTimes(2);
    expect(getMock.mock.calls[0][0].publicKey.extensions).toBeDefined();
    expect(getMock.mock.calls[0][0].signal).toBeInstanceOf(AbortSignal);
    expect(getMock.mock.calls[1][0].publicKey.extensions).toBeUndefined();
    expect(getMock.mock.calls[1][0].signal).toBeInstanceOf(AbortSignal);
    expect(result.prfBytes).toBeNull();
    expect(result.prfEnabled).toBe(false);
    expect(result.prfRequested).toBe(true);
    expect(result.prfRetriedWithoutExt).toBe(true);
    expect(result.returnedExtensionKeys).toEqual([]);
    expect(result.credential.extensions).toEqual({});
    expect(JSON.stringify(result.credential).toLowerCase()).not.toContain("prf");
  });

  it("retries get() without extensions on InvalidStateError and handles non-Error string rejections", async () => {
    const getMock = vi
      .fn()
      .mockRejectedValueOnce(
        new DOMException("Authenticator invalid state", "InvalidStateError"),
      )
      .mockRejectedValueOnce("android credential manager rejected");

    Object.defineProperty(navigator, "credentials", {
      value: { get: getMock },
      configurable: true,
    });

    await expect(
      getPasskeyCredential({
        challenge: base64UrlEncode(new Uint8Array([5, 6, 7, 8])),
        extensions: {
          prf: {
            eval: {
              first: base64UrlEncode(new TextEncoder().encode("phantom-snap-vault-v1")),
            },
          },
        },
      }),
    ).rejects.toMatchObject({
      errorName: "UnknownError",
      message: "android credential manager rejected",
      prfRequested: true,
      prfRetriedWithoutExt: true,
    });
    expect(getMock).toHaveBeenCalledTimes(2);
  });

  it("clamps oversized server timeout to 60s and aborts the AbortSignal on timeout", async () => {
    vi.useFakeTimers();
    let capturedSignal: AbortSignal | undefined;

    const getMock = vi.fn().mockImplementation(
      (options: { publicKey: PublicKeyCredentialRequestOptions; signal?: AbortSignal }) => {
        capturedSignal = options.signal;
        expect(options.publicKey.timeout).toBe(60_000);
        return new Promise(() => {});
      },
    );

    Object.defineProperty(navigator, "credentials", {
      value: { get: getMock },
      configurable: true,
    });

    const promise = getPasskeyCredential({
      challenge: base64UrlEncode(new Uint8Array([5, 6, 7, 8])),
      timeout: 300_000,
    });

    const rejectionExpectation = expect(promise).rejects.toMatchObject({
      errorName: "TimeoutError",
    });
    await vi.advanceTimersByTimeAsync(63_500);
    await rejectionExpectation;
    expect(capturedSignal).toBeInstanceOf(AbortSignal);
    expect(capturedSignal!.aborted).toBe(true);
    vi.useRealTimers();
  });

  it("surfaces DOMException name and message on non-retryable get() errors", async () => {
    const getMock = vi
      .fn()
      .mockRejectedValueOnce(
        new DOMException("The operation was aborted or denied.", "NotAllowedError"),
      );

    Object.defineProperty(navigator, "credentials", {
      value: { get: getMock },
      configurable: true,
    });

    await expect(
      getPasskeyCredential({
        challenge: base64UrlEncode(new Uint8Array([5, 6, 7, 8])),
        extensions: {
          prf: {
            eval: {
              first: base64UrlEncode(new TextEncoder().encode("phantom-snap-vault-v1")),
            },
          },
        },
      }),
    ).rejects.toThrow("NotAllowedError: The operation was aborted or denied.");
    expect(getMock).toHaveBeenCalledTimes(1);
  });

  it("extracts PRF locally during registration and strips all PRF data from serialized payload", () => {
    const secretPrf = new Uint8Array(32).fill(0xab);
    const prfB64 = base64UrlEncode(secretPrf);
    const rawId = new Uint8Array([1, 2, 3]).buffer;
    const attestationObject = new Uint8Array([4, 5, 6]).buffer;
    const clientDataJSON = new Uint8Array([7, 8, 9]).buffer;

    const fakeCredential = {
      id: "cred-1",
      rawId,
      type: "public-key",
      response: {
        attestationObject,
        clientDataJSON,
        getTransports: () => ["internal"],
      },
      getClientExtensionResults: () => ({
        prf: {
          enabled: true,
          results: {
            first: secretPrf.slice().buffer,
          },
        },
      }),
    } as unknown as PublicKeyCredential;

    const result = serializeRegistrationCredential(fakeCredential);
    const serializedJson = JSON.stringify(result.credential);

    expect(result.prfEnabled).toBe(true);
    expect(result.prfBytes).not.toBeNull();
    expect(Array.from(result.prfBytes!)).toEqual(Array.from(secretPrf));
    expect(result.credential.extensions).toEqual({});
    expect(serializedJson.toLowerCase()).not.toContain("prf");
    expect(serializedJson).not.toContain(prfB64);
  });

  it("extracts PRF locally during authentication and strips all PRF data from serialized payload", () => {
    const secretPrf = new Uint8Array(32).fill(0xcd);
    const prfB64 = base64UrlEncode(secretPrf);

    const fakeCredential = {
      id: "cred-2",
      rawId: new Uint8Array([11, 12, 13]).buffer,
      type: "public-key",
      response: {
        authenticatorData: new Uint8Array([21, 22]).buffer,
        clientDataJSON: new Uint8Array([23, 24]).buffer,
        signature: new Uint8Array([25, 26]).buffer,
        userHandle: new Uint8Array([27, 28]).buffer,
      },
      getClientExtensionResults: () => ({
        prf: {
          enabled: true,
          results: {
            first: secretPrf.slice().buffer,
          },
        },
      }),
    } as unknown as PublicKeyCredential;

    const result = serializeAuthenticationCredential(fakeCredential);
    const serializedJson = JSON.stringify(result.credential);

    expect(result.prfEnabled).toBe(true);
    expect(result.prfBytes).not.toBeNull();
    expect(Array.from(result.prfBytes!)).toEqual(Array.from(secretPrf));
    expect(result.credential.extensions).toEqual({});
    expect(serializedJson.toLowerCase()).not.toContain("prf");
    expect(serializedJson).not.toContain(prfB64);
    expect(result.credential.response.userHandle).toBe(
      base64UrlEncode(new Uint8Array([27, 28])),
    );

    const emptyHandleCredential = {
      ...fakeCredential,
      response: {
        ...(fakeCredential.response as AuthenticatorAssertionResponse),
        userHandle: new ArrayBuffer(0),
      },
    } as unknown as PublicKeyCredential;
    const emptyHandleResult = serializeAuthenticationCredential(emptyHandleCredential);
    expect(emptyHandleResult.credential.response.userHandle).toBeNull();
  });
});
