import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { detectDefaultDeviceLabel, isInvalidStateError } from "./deviceLabel";
import { DeviceLinkPanel } from "./DeviceLinkPanel";
import { DevicesAndPasskeysPanel } from "./DevicesAndPasskeysPanel";
import { encodeLinkPayload, parseLinkPayload, parsePairingCode } from "./linkPayload";
import { QrCodeSvg } from "./QrCodeSvg";
import * as webauthn from "./webauthn";

const SAMPLE_LINK_ID = "link_id_0123456789abcdef";
const SAMPLE_APPROVE_CODE = "approve_code_0123456789abcdef";
const SAMPLE_POLL_SECRET = "poll_secret_NEVER_IN_QR_012345";
const SAMPLE_PAIRING_CODE = "AB23-CD45";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
  delete (window as { BarcodeDetector?: unknown }).BarcodeDetector;
});

describe("QR link payload and pairing code parsing", () => {
  it("encodes only link_id and approve_code and never poll_secret", () => {
    const encoded = encodeLinkPayload(SAMPLE_LINK_ID, SAMPLE_APPROVE_CODE);
    expect(encoded).toBe(`pslink:v1:${SAMPLE_LINK_ID}:${SAMPLE_APPROVE_CODE}`);
    expect(encoded).not.toContain(SAMPLE_POLL_SECRET);

    const parsed = parseLinkPayload(encoded);
    expect(parsed).toEqual({
      linkId: SAMPLE_LINK_ID,
      approveCode: SAMPLE_APPROVE_CODE,
    });
  });

  it("rejects malformed or wrong-prefix payloads", () => {
    expect(parseLinkPayload("")).toBeNull();
    expect(parseLinkPayload("https://evil.example/link")).toBeNull();
    expect(parseLinkPayload("pslink:v2:abc:def")).toBeNull();
    expect(
      parseLinkPayload(`pslink:v1:${SAMPLE_LINK_ID}:${SAMPLE_APPROVE_CODE}:extra`),
    ).toBeNull();
    expect(parseLinkPayload("pslink:v1:short:short")).toBeNull();
  });

  it("normalizes valid 8-char pairing codes and rejects ambiguous characters", () => {
    expect(parsePairingCode("ab23cd45")).toBe("AB23-CD45");
    expect(parsePairingCode("  ab23 - cd45  ")).toBe("AB23-CD45");
    expect(parsePairingCode("2345 6789")).toBe("2345-6789");
    expect(parsePairingCode("01IL-OU23")).toBeNull();
    expect(parsePairingCode("AB23-CD4")).toBeNull();
    expect(parsePairingCode("AB23-CD456")).toBeNull();
  });
});

describe("deviceLabel helpers", () => {
  it("detects friendly browser and OS labels with fallback", () => {
    expect(
      detectDefaultDeviceLabel(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
      ),
    ).toBe("Edge on Windows");
    expect(
      detectDefaultDeviceLabel(
        "Mozilla/5.0 (Linux; Android 14; Pixel 9) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36",
      ),
    ).toBe("Chrome on Android");
    expect(
      detectDefaultDeviceLabel(
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 Version/17.0 Safari/605.1.15",
      ),
    ).toBe("Safari on macOS");
    expect(detectDefaultDeviceLabel("")).toBe("This Browser");
  });

  it("detects InvalidStateError from DOMException or Error message", () => {
    expect(
      isInvalidStateError(new DOMException("already registered", "InvalidStateError")),
    ).toBe(true);
    expect(
      isInvalidStateError(new Error("InvalidStateError: credential exists")),
    ).toBe(true);
    expect(
      isInvalidStateError(new DOMException("cancelled", "NotAllowedError")),
    ).toBe(false);
  });
});

describe("QrCodeSvg", () => {
  it("renders declarative SVG rect elements without inline style or data URLs", () => {
    const payload = encodeLinkPayload(SAMPLE_LINK_ID, SAMPLE_APPROVE_CODE);
    const { container } = render(<QrCodeSvg value={payload} label="Test QR" />);

    const svg = container.querySelector("svg");
    expect(svg).not.toBeNull();
    expect(svg?.getAttribute("role")).toBe("img");
    expect(svg?.getAttribute("aria-label")).toBe("Test QR");
    expect(svg?.getAttribute("style")).toBeNull();

    const rects = container.querySelectorAll("rect");
    expect(rects.length).toBeGreaterThan(20);
    for (const rect of rects) {
      expect(rect.getAttribute("style")).toBeNull();
    }
    expect(container.querySelector("img")).toBeNull();
    expect(container.innerHTML).not.toContain("data:");
  });
});

describe("DeviceLinkPanel", () => {
  it("shows pairing code, device-agnostic copy, polls pending then approved, and notifies onLinked", async () => {
    vi.useFakeTimers();

    const linkedUser = {
      id: "user-1",
      username: "alice_01",
      tier: "free",
    };

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith("/api/v1/auth/link/start")) {
        return jsonResponse({
          link_id: SAMPLE_LINK_ID,
          poll_secret: SAMPLE_POLL_SECRET,
          approve_code: SAMPLE_APPROVE_CODE,
          pairing_code: SAMPLE_PAIRING_CODE,
          expires_in_secs: 90,
        });
      }
      if (url.endsWith("/api/v1/auth/link/poll")) {
        const body = JSON.parse(String(init?.body ?? "{}"));
        expect(body).toEqual({
          link_id: SAMPLE_LINK_ID,
          poll_secret: SAMPLE_POLL_SECRET,
        });
        const pollCount = fetchMock.mock.calls.filter((call) =>
          String(call[0]).endsWith("/api/v1/auth/link/poll"),
        ).length;
        if (pollCount === 1) {
          return jsonResponse({ status: "pending", user: null });
        }
        return jsonResponse({ status: "approved", user: linkedUser });
      }
      return jsonResponse({ error: "unexpected" }, 404);
    });

    vi.stubGlobal("fetch", fetchMock);
    const onLinked = vi.fn();

    render(<DeviceLinkPanel onLinked={onLinked} />);

    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(screen.getByText("Link Code")).toBeTruthy();
    expect(screen.getByText(SAMPLE_PAIRING_CODE)).toBeTruthy();
    expect(screen.queryByText("Verification Code")).toBeNull();
    expect(screen.getByText(/any signed-in device/i)).toBeTruthy();
    expect(screen.getByRole("button", { name: "Copy Code" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Copy Full Link Code" })).toBeNull();

    // First poll: pending
    await act(async () => {
      vi.advanceTimersByTime(2_000);
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(onLinked).not.toHaveBeenCalled();

    // Second poll: approved
    await act(async () => {
      vi.advanceTimersByTime(2_000);
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(onLinked).toHaveBeenCalledTimes(1);
    expect(onLinked).toHaveBeenCalledWith(linkedUser);
  });
});

describe("DevicesAndPasskeysPanel", () => {
  it("disables remove for single passkey, adds passkey, and approves both full link and short pairing codes", async () => {
    const initialPasskeys = [
      {
        credential_id: "cred-1",
        label: "Phone",
        created_at: "2026-12-20T10:00:00Z",
      },
    ];
    const addedPasskey = {
      credential_id: "cred-2",
      label: "Laptop",
      created_at: "2026-12-27T10:00:00Z",
    };

    let approvePayloadCalled = false;
    let approveCodeCalled = false;

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";

      if (url.endsWith("/api/v1/auth/passkeys") && method === "GET") {
        return jsonResponse(initialPasskeys);
      }
      if (url.endsWith("/api/v1/auth/passkeys/add/start") && method === "POST") {
        return jsonResponse({
          challenge_id: "chal-add-1",
          publicKey: { challenge: "abc" },
        });
      }
      if (url.endsWith("/api/v1/auth/passkeys/add/finish") && method === "POST") {
        const body = JSON.parse(String(init?.body ?? "{}"));
        expect(body.credential.extensions).toEqual({});
        return jsonResponse(addedPasskey, 201);
      }
      if (url.endsWith("/api/v1/auth/passkeys/cred-2") && method === "DELETE") {
        return new Response(null, { status: 204 });
      }
      if (url.endsWith("/api/v1/auth/link/inspect") && method === "POST") {
        return jsonResponse({
          pairing_code: SAMPLE_PAIRING_CODE,
          expires_in_secs: 75,
        });
      }
      if (url.endsWith("/api/v1/auth/link/approve") && method === "POST") {
        approvePayloadCalled = true;
        return new Response(null, { status: 204 });
      }
      if (url.endsWith("/api/v1/auth/link/inspect-code") && method === "POST") {
        const body = JSON.parse(String(init?.body ?? "{}"));
        expect(body).toEqual({ pairing_code: "AB23-CD45" });
        return jsonResponse({
          pairing_code: SAMPLE_PAIRING_CODE,
          expires_in_secs: 70,
        });
      }
      if (url.endsWith("/api/v1/auth/link/approve-code") && method === "POST") {
        approveCodeCalled = true;
        return new Response(null, { status: 204 });
      }
      return jsonResponse({ error: "unexpected" }, 404);
    });

    vi.stubGlobal("fetch", fetchMock);
    vi.spyOn(webauthn, "createPasskeyCredential").mockResolvedValue({
      credential: {
        id: "cred-2",
        rawId: "cred-2",
        type: "public-key",
        response: {
          attestationObject: "att",
          clientDataJSON: "cdj",
        },
        extensions: {},
      },
      prfBytes: null,
      prfEnabled: false,
      returnedExtensionKeys: [],
      prfRequested: true,
      prfRetriedWithoutExt: false,
    });

    render(<DevicesAndPasskeysPanel authMethod="device-link" />);

    // Single passkey: Remove button is disabled with explanatory title.
    const removeButtonsInitial = await screen.findAllByRole("button", {
      name: "Remove",
    });
    expect(removeButtonsInitial).toHaveLength(1);
    expect((removeButtonsInitial[0] as HTMLButtonElement).disabled).toBe(true);
    expect(removeButtonsInitial[0].getAttribute("title")).toBe(
      "At least one passkey is required",
    );

    // Add a second passkey.
    fireEvent.change(screen.getByLabelText("Device Label"), {
      target: { value: "Laptop" },
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Add Passkey for This Browser" }),
    );

    await waitFor(() => {
      expect(screen.getByText("Laptop")).toBeTruthy();
    });

    const removeButtonsAfterAdd = screen.getAllByRole("button", {
      name: "Remove",
    });
    expect(removeButtonsAfterAdd).toHaveLength(2);
    expect((removeButtonsAfterAdd[0] as HTMLButtonElement).disabled).toBe(false);

    // Remove the added passkey.
    fireEvent.click(removeButtonsAfterAdd[1]);
    await waitFor(() => {
      expect(screen.queryByText("Laptop")).toBeNull();
    });

    // Full link payload -> inspect -> confirm -> approve.
    const pasted = encodeLinkPayload(SAMPLE_LINK_ID, SAMPLE_APPROVE_CODE);
    const codeInput = screen.getByLabelText("Enter Pairing Code or Link Code");
    fireEvent.change(codeInput, { target: { value: pasted } });
    fireEvent.click(screen.getByRole("button", { name: "Verify Code" }));

    await waitFor(() => {
      expect(
        screen.getByText(/Confirm this code matches your other device:/i),
      ).toBeTruthy();
      expect(screen.getByText(SAMPLE_PAIRING_CODE)).toBeTruthy();
    });
    expect(approvePayloadCalled).toBe(false);

    fireEvent.click(screen.getByRole("button", { name: "Approve Device" }));
    await waitFor(() => {
      expect(approvePayloadCalled).toBe(true);
    });

    // Short 8-char pairing code (lowercase, no hyphen) -> inspect-code -> confirm -> approve-code.
    fireEvent.change(codeInput, { target: { value: "ab23cd45" } });
    fireEvent.click(screen.getByRole("button", { name: "Verify Code" }));

    await waitFor(() => {
      expect(
        screen.getByText(/verified\. Tap Approve Device to sign in\./i),
      ).toBeTruthy();
      expect(screen.getByText(SAMPLE_PAIRING_CODE)).toBeTruthy();
    });
    expect(approveCodeCalled).toBe(false);

    fireEvent.click(screen.getByRole("button", { name: "Approve Device" }));
    await waitFor(() => {
      expect(approveCodeCalled).toBe(true);
    });
  });

  it("collapses add passkey form when signed in with passkey and shows friendly InvalidStateError", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith("/api/v1/auth/passkeys")) {
        return jsonResponse([
          {
            credential_id: "cred-1",
            label: "Edge on Windows",
            created_at: "2026-12-20T10:00:00Z",
          },
        ]);
      }
      if (url.endsWith("/api/v1/auth/passkeys/add/start") && init?.method === "POST") {
        return jsonResponse({
          challenge_id: "chal-dup",
          publicKey: { challenge: "abc" },
        });
      }
      return jsonResponse({ error: "unexpected" }, 404);
    });
    vi.stubGlobal("fetch", fetchMock);
    vi.spyOn(webauthn, "createPasskeyCredential").mockRejectedValue(
      new DOMException("Excluded credential", "InvalidStateError"),
    );

    render(<DevicesAndPasskeysPanel authMethod="passkey" />);

    expect(
      await screen.findByText("Signed in with a passkey on this browser"),
    ).toBeTruthy();

    const summary = screen.getByText("Add a backup passkey or another authenticator");
    const details = summary.closest("details");
    expect(details).not.toBeNull();
    expect(details!.open).toBe(false);

    fireEvent.click(summary);
    fireEvent.click(screen.getByRole("button", { name: "Add Another Passkey" }));

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain(
      "This browser or authenticator already has a passkey registered for your account.",
    );
  });

  it("attaches MediaStream after video renders, stops tracks on unmount during pending permission", async () => {
    const trackStop = vi.fn();
    const fakeStream = {
      getTracks: () => [{ stop: trackStop }],
    } as unknown as MediaStream;

    let resolveStream!: (stream: MediaStream) => void;
    const getUserMediaMock = vi.fn(
      () =>
        new Promise<MediaStream>((resolve) => {
          resolveStream = resolve;
        }),
    );

    class FakeBarcodeDetector {
      detect = vi.fn().mockResolvedValue([]);
    }
    (window as { BarcodeDetector?: unknown }).BarcodeDetector = FakeBarcodeDetector;
    Object.defineProperty(navigator, "mediaDevices", {
      value: { getUserMedia: getUserMediaMock },
      configurable: true,
    });
    vi.stubGlobal("fetch", vi.fn(async () => jsonResponse([])));

    const { unmount } = render(<DevicesAndPasskeysPanel />);
    const scanButton = await screen.findByRole("button", {
      name: "Scan QR with Camera",
    });

    fireEvent.click(scanButton);
    expect(getUserMediaMock).toHaveBeenCalledTimes(1);

    // Unmount while getUserMedia promise is still pending.
    unmount();

    await act(async () => {
      resolveStream(fakeStream);
      await Promise.resolve();
    });

    expect(trackStop).toHaveBeenCalledTimes(1);
  });

  it("surfaces video.play() errors visibly in alert", async () => {
    const trackStop = vi.fn();
    const fakeStream = {
      getTracks: () => [{ stop: trackStop }],
    } as unknown as MediaStream;

    class FakeBarcodeDetector {
      detect = vi.fn().mockResolvedValue([]);
    }
    (window as { BarcodeDetector?: unknown }).BarcodeDetector = FakeBarcodeDetector;
    Object.defineProperty(navigator, "mediaDevices", {
      value: { getUserMedia: vi.fn().mockResolvedValue(fakeStream) },
      configurable: true,
    });
    vi.spyOn(HTMLMediaElement.prototype, "play").mockRejectedValue(
      new Error("Autoplay blocked by policy"),
    );
    Object.defineProperty(HTMLMediaElement.prototype, "readyState", {
      get: () => 2,
      configurable: true,
    });
    vi.stubGlobal("fetch", vi.fn(async () => jsonResponse([])));

    render(<DevicesAndPasskeysPanel />);
    const scanButton = await screen.findByRole("button", {
      name: "Scan QR with Camera",
    });

    fireEvent.click(scanButton);

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Autoplay blocked by policy");
    expect(trackStop).toHaveBeenCalled();
  });
});
