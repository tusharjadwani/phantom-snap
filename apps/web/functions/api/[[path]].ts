const DEFAULT_API_ORIGIN = "https://phantom-snap-api.onrender.com";

const ALLOWED_REQUEST_HEADERS = ["content-type", "accept", "cookie"] as const;

const STRIPPED_RESPONSE_HEADERS = new Set([
  "set-cookie",
  "connection",
  "transfer-encoding",
  "content-encoding",
  "content-length",
]);

interface PagesEnv {
  API_ORIGIN?: string;
}

export interface EventContext<
  Env = PagesEnv,
  Params extends string = string,
  Data = Record<string, unknown>,
> {
  request: Request;
  env: Env;
  params: Record<Params, string | string[]>;
  data: Data;
  next: (input?: Request | string, init?: RequestInit) => Promise<Response>;
  waitUntil: (promise: Promise<unknown>) => void;
}

interface HeadersWithGetSetCookie {
  getSetCookie?: () => string[];
}

function isLocalhostHttp(url: URL): boolean {
  return (
    url.protocol === "http:" &&
    (url.hostname === "localhost" || url.hostname === "127.0.0.1")
  );
}

/**
 * Validates and normalizes the upstream API origin.
 * Only HTTPS origins are permitted except for http://localhost and http://127.0.0.1.
 */
export function resolveUpstreamOrigin(rawOrigin?: string): string {
  const candidate = rawOrigin?.trim() || DEFAULT_API_ORIGIN;
  const parsed = new URL(candidate);

  if (parsed.username || parsed.password) {
    throw new Error("Upstream API origin must not contain credentials");
  }

  if (parsed.protocol !== "https:" && !isLocalhostHttp(parsed)) {
    throw new Error(
      "Upstream API origin must use HTTPS (except http://localhost or http://127.0.0.1)",
    );
  }

  return parsed.origin;
}

/**
 * Strips any Domain= attribute from a Set-Cookie header so the cookie remains
 * strictly host-only on the Cloudflare Pages origin.
 */
export function stripSetCookieDomain(setCookie: string): string {
  return setCookie
    .split(";")
    .map((part) => part.trim())
    .filter((part) => part.length > 0 && !/^domain\s*=/i.test(part))
    .join("; ");
}

function extractSetCookies(headers: Headers): string[] {
  const typedHeaders = headers as unknown as HeadersWithGetSetCookie;
  if (typeof typedHeaders.getSetCookie === "function") {
    return typedHeaders.getSetCookie();
  }
  const single = headers.get("set-cookie");
  return single ? [single] : [];
}

function buildUpstreamHeaders(request: Request, requestOrigin: string): Headers {
  const headers = new Headers();

  for (const name of ALLOWED_REQUEST_HEADERS) {
    const value = request.headers.get(name);
    if (value !== null) {
      headers.set(name, value);
    }
  }

  // Forward the Pages origin so backend origin checks match the browser origin.
  // Hop-by-hop, host, connection, content-length, and cf-* headers are omitted.
  headers.set("origin", requestOrigin);
  return headers;
}

function buildProxyErrorResponse(status: number, message: string): Response {
  return new Response(JSON.stringify({ error: message }), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

export async function onRequest(context: EventContext<PagesEnv>): Promise<Response> {
  const requestUrl = new URL(context.request.url);
  const originHeader = context.request.headers.get("origin");
  const secFetchSite = context.request.headers.get("sec-fetch-site");

  if (
    (originHeader !== null && originHeader !== requestUrl.origin) ||
    secFetchSite?.trim().toLowerCase() === "cross-site"
  ) {
    return buildProxyErrorResponse(403, "Cross-origin API requests are forbidden");
  }

  let upstreamOrigin: string;
  try {
    upstreamOrigin = resolveUpstreamOrigin(context.env.API_ORIGIN);
  } catch {
    return buildProxyErrorResponse(502, "Invalid upstream API configuration");
  }

  if (requestUrl.pathname !== "/api" && !requestUrl.pathname.startsWith("/api/")) {
    return buildProxyErrorResponse(404, "Not found");
  }

  const upstreamUrl = `${upstreamOrigin}${requestUrl.pathname}${requestUrl.search}`;
  const method = context.request.method.toUpperCase();
  const hasBody = method !== "GET" && method !== "HEAD";

  let upstreamResponse: Response;
  try {
    upstreamResponse = await fetch(upstreamUrl, {
      method,
      headers: buildUpstreamHeaders(context.request, requestUrl.origin),
      body: hasBody ? context.request.body : undefined,
      redirect: "manual",
    });
  } catch {
    return buildProxyErrorResponse(502, "Upstream API unavailable");
  }

  const responseHeaders = new Headers();
  upstreamResponse.headers.forEach((value, key) => {
    const lowerKey = key.toLowerCase();
    if (STRIPPED_RESPONSE_HEADERS.has(lowerKey) || lowerKey.startsWith("cf-")) {
      return;
    }
    responseHeaders.append(key, value);
  });

  for (const cookie of extractSetCookies(upstreamResponse.headers)) {
    const hostOnlyCookie = stripSetCookieDomain(cookie);
    if (hostOnlyCookie.length > 0) {
      responseHeaders.append("Set-Cookie", hostOnlyCookie);
    }
  }

  responseHeaders.set("Cache-Control", "no-store");
  responseHeaders.set("X-Content-Type-Options", "nosniff");

  return new Response(upstreamResponse.body, {
    status: upstreamResponse.status,
    statusText: upstreamResponse.statusText,
    headers: responseHeaders,
  });
}
