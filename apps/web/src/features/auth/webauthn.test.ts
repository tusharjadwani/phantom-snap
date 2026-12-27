import { describe, expect, it } from "vitest";
import {
  base64UrlDecode,
  base64UrlEncode,
  serializeAuthenticationCredential,
  serializeRegistrationCredential,
  toPublicKeyCreationOptions,
  toPublicKeyRequestOptions,
} from "./webauthn";

describe("webauthn helpers", () => {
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

    const prfExt = (
      options.extensions as { prf?: { eval?: { first?: Uint8Array } } }
    )?.prf;
    expect(Array.from(prfExt!.eval!.first!)).toEqual(Array.from(prfSalt));
  });

  it("converts webauthn-rs request options including allowCredentials and PRF salt", () => {
    const challenge = new Uint8Array([5, 6, 7, 8]);
    const allowedId = new Uint8Array([42, 43, 44]);
    const prfSalt = new TextEncoder().encode("phantom-snap-vault-v1");

    const options = toPublicKeyRequestOptions({
      challenge: base64UrlEncode(challenge),
      rpId: "localhost",
      allowCredentials: [
        { id: base64UrlEncode(allowedId), type: "public-key" },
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
    const prfExt = (
      options.extensions as { prf?: { eval?: { first?: Uint8Array } } }
    )?.prf;
    expect(Array.from(prfExt!.eval!.first!)).toEqual(Array.from(prfSalt));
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
