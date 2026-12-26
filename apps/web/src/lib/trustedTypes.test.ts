import { afterEach, describe, expect, it, vi } from "vitest";
import { toTrustedWorkerUrl } from "./trustedTypes";

describe("toTrustedWorkerUrl", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it("returns validated same-origin href string when trustedTypes is unavailable", () => {
    vi.stubGlobal("trustedTypes", undefined);

    expect(toTrustedWorkerUrl("/assets/crypto.worker.js")).toBe(
      `${window.location.origin}/assets/crypto.worker.js`,
    );
    expect(
      toTrustedWorkerUrl(`${window.location.origin}/assets/crypto.worker.js`),
    ).toBe(`${window.location.origin}/assets/crypto.worker.js`);
  });

  it("creates the named phantom-worker policy once and calls createScriptURL for same-origin URLs", () => {
    const createScriptURL = vi.fn((input: string) => ({
      __brand: "TrustedScriptURL" as const,
      value: input,
      toString: () => input,
    }));

    const createPolicy = vi.fn(
      (
        _name: string,
        rules: { createScriptURL: (input: string) => string },
      ) => ({
        createScriptURL: (input: string) =>
          createScriptURL(rules.createScriptURL(input)),
      }),
    );

    vi.stubGlobal("trustedTypes", { createPolicy });

    const first = toTrustedWorkerUrl("/assets/crypto.worker-a.js");
    const second = toTrustedWorkerUrl(
      `${window.location.origin}/assets/crypto.worker-b.js`,
    );

    expect(createPolicy).toHaveBeenCalledTimes(1);
    expect(createPolicy).toHaveBeenCalledWith("phantom-worker", {
      createScriptURL: expect.any(Function),
    });
    expect(createScriptURL).toHaveBeenCalledTimes(2);
    expect(createScriptURL).toHaveBeenNthCalledWith(
      1,
      `${window.location.origin}/assets/crypto.worker-a.js`,
    );
    expect(createScriptURL).toHaveBeenNthCalledWith(
      2,
      `${window.location.origin}/assets/crypto.worker-b.js`,
    );
    expect(String(first)).toBe(
      `${window.location.origin}/assets/crypto.worker-a.js`,
    );
    expect(String(second)).toBe(
      `${window.location.origin}/assets/crypto.worker-b.js`,
    );
  });

  it("rejects cross-origin, javascript, data, and blob URLs when trustedTypes is unavailable", () => {
    vi.stubGlobal("trustedTypes", undefined);

    expect(() =>
      toTrustedWorkerUrl("https://evil.example/worker.js"),
    ).toThrow(TypeError);
    expect(() => toTrustedWorkerUrl("//evil.example/worker.js")).toThrow(
      TypeError,
    );
    expect(() => toTrustedWorkerUrl("javascript:alert(1)")).toThrow(TypeError);
    expect(() =>
      toTrustedWorkerUrl("data:text/javascript,console.log(1)"),
    ).toThrow(TypeError);
    expect(() =>
      toTrustedWorkerUrl(
        `blob:${window.location.origin}/00000000-0000-0000-0000-000000000000`,
      ),
    ).toThrow(TypeError);
  });

  it("rejects cross-origin, javascript, data, and blob URLs inside the trustedTypes policy", () => {
    const createScriptURL = vi.fn((value: string) => ({
      toString: () => value,
    }));
    const createPolicy = vi.fn(
      (
        _name: string,
        rules: { createScriptURL: (input: string) => string },
      ) => ({
        createScriptURL: (input: string) =>
          createScriptURL(rules.createScriptURL(input)),
      }),
    );

    vi.stubGlobal("trustedTypes", { createPolicy });

    expect(() =>
      toTrustedWorkerUrl("https://evil.example/worker.js"),
    ).toThrow(TypeError);
    expect(() => toTrustedWorkerUrl("javascript:alert(1)")).toThrow(TypeError);
    expect(() =>
      toTrustedWorkerUrl("data:text/javascript,console.log(1)"),
    ).toThrow(TypeError);
    expect(() =>
      toTrustedWorkerUrl(
        `blob:${window.location.origin}/00000000-0000-0000-0000-000000000000`,
      ),
    ).toThrow(TypeError);
    expect(createScriptURL).not.toHaveBeenCalled();
  });
});
