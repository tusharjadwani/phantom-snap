import { describe, expect, it, vi } from "vitest";
import { onRequest } from "./[[path]]";

function createContext(
  request: Request,
  env: { API_ORIGIN?: string } = {},
) {
  return {
    request,
    env,
    params: { path: [] as string[] },
    data: {},
    next: vi.fn(),
    waitUntil: vi.fn(),
  };
}

describe("Cloudflare Pages API proxy", () => {
  it("rejects cross-origin Origin headers with 403 and security headers without calling upstream", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);

    const request = new Request("https://phantom-snap.pages.dev/api/v1/auth/me", {
      method: "GET",
      headers: {
        Origin: "https://evil.example",
      },
    });

    const response = await onRequest(createContext(request));
    expect(response.status).toBe(403);
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(response.headers.get("x-content-type-options")).toBe("nosniff");
    expect(fetchMock).not.toHaveBeenCalled();

    vi.unstubAllGlobals();
  });

  it("rejects Sec-Fetch-Site: cross-site requests with 403 without calling upstream", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);

    const request = new Request("https://phantom-snap.pages.dev/api/v1/auth/logout", {
      method: "POST",
      headers: {
        "Sec-Fetch-Site": "cross-site",
      },
    });

    const response = await onRequest(createContext(request));
    expect(response.status).toBe(403);
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(response.headers.get("x-content-type-options")).toBe("nosniff");
    expect(fetchMock).not.toHaveBeenCalled();

    vi.unstubAllGlobals();
  });

  it("forwards same-origin requests with allowlisted headers and strips hop-by-hop/cf headers", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ id: "u1", username: "alice", tier: "free" }), {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "CF-Ray": "ray-id-123",
        },
      }),
    );
    vi.stubGlobal("fetch", fetchMock);

    const request = new Request(
      "https://phantom-snap.pages.dev/api/v1/auth/me?check=1",
      {
        method: "GET",
        headers: {
          Origin: "https://phantom-snap.pages.dev",
          "Sec-Fetch-Site": "same-origin",
          Accept: "application/json",
          Cookie: "ps_session=abc123",
          "CF-Connecting-IP": "203.0.113.10",
          Connection: "keep-alive",
        },
      },
    );

    const response = await onRequest(
      createContext(request, { API_ORIGIN: "https://api.example.com" }),
    );

    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(response.headers.get("x-content-type-options")).toBe("nosniff");
    expect(response.headers.get("cf-ray")).toBeNull();

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [targetUrl, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(targetUrl).toBe("https://api.example.com/api/v1/auth/me?check=1");
    expect(init.method).toBe("GET");
    const forwardedHeaders = init.headers as Headers;
    expect(forwardedHeaders.get("origin")).toBe("https://phantom-snap.pages.dev");
    expect(forwardedHeaders.get("accept")).toBe("application/json");
    expect(forwardedHeaders.get("cookie")).toBe("ps_session=abc123");
    expect(forwardedHeaders.get("cf-connecting-ip")).toBeNull();
    expect(forwardedHeaders.get("connection")).toBeNull();

    vi.unstubAllGlobals();
  });

  it("preserves multiple Set-Cookie headers while stripping Domain= attributes", async () => {
    const upstreamHeaders = new Headers({
      "Content-Type": "application/json",
    });
    upstreamHeaders.append(
      "Set-Cookie",
      "ps_session=tok1; Domain=phantom-snap-api.onrender.com; HttpOnly; Secure; SameSite=Strict; Path=/",
    );
    upstreamHeaders.append(
      "Set-Cookie",
      "ps_csrf=tok2; domain=.example.com; Secure; SameSite=Strict; Path=/",
    );

    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: upstreamHeaders,
      }),
    );
    vi.stubGlobal("fetch", fetchMock);

    const request = new Request(
      "https://phantom-snap.pages.dev/api/v1/auth/login/finish",
      {
        method: "POST",
        headers: {
          Origin: "https://phantom-snap.pages.dev",
          "Sec-Fetch-Site": "same-origin",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ challenge_id: "c1", credential: {} }),
      },
    );

    const response = await onRequest(createContext(request));
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(response.headers.get("x-content-type-options")).toBe("nosniff");

    const cookies = response.headers.getSetCookie();
    expect(cookies).toEqual([
      "ps_session=tok1; HttpOnly; Secure; SameSite=Strict; Path=/",
      "ps_csrf=tok2; Secure; SameSite=Strict; Path=/",
    ]);

    vi.unstubAllGlobals();
  });
});
