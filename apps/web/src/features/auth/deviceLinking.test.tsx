import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { DeviceLinkPanel } from "./DeviceLinkPanel";
import { DevicesAndPasskeysPanel } from "./DevicesAndPasskeysPanel";
import { encodeLinkPayload, parseLinkPayload } from "./linkPayload";
import { QrCodeSvg } from "./QrCodeSvg";
import * as webauthn from "./webauthn";

const SAMPLE_LINK_ID = "link_id_0123456789abcdef";
const SAMPLE_APPROVE_CODE = "approve_code_0123456789abcdef";
const SAMPLE_POLL_SECRET = "poll_secret_NEVER_IN_QR_012345";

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
});

describe("QR link payload encoding and parsing", () => {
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
  it("starts link, polls pending then approved, and notifies onLinked", async () => {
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
          verification_code: "482-910",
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

    expect(screen.getByText("482-910")).toBeTruthy();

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
  it("disables remove for single passkey, adds passkey, and requires confirmation to approve link", async () => {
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

    let approveCalled = false;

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
          verification_code: "654-321",
          expires_in_secs: 75,
        });
      }
      if (url.endsWith("/api/v1/auth/link/approve") && method === "POST") {
        approveCalled = true;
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

    render(<DevicesAndPasskeysPanel />);

    // Single passkey: Remove button is disabled.
    const removeButtonsInitial = await screen.findAllByRole("button", {
      name: "Remove",
    });
    expect(removeButtonsInitial).toHaveLength(1);
    expect((removeButtonsInitial[0] as HTMLButtonElement).disabled).toBe(true);

    // Add a second passkey.
    fireEvent.change(screen.getByLabelText("Device Label (optional)"), {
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

    // Paste link code -> inspect -> confirm -> approve.
    const pasted = encodeLinkPayload(SAMPLE_LINK_ID, SAMPLE_APPROVE_CODE);
    fireEvent.change(screen.getByLabelText("Paste Link Code"), {
      target: { value: pasted },
    });
    fireEvent.click(screen.getByRole("button", { name: "Verify Link Code" }));

    await waitFor(() => {
      expect(screen.getByText("654-321")).toBeTruthy();
    });
    expect(approveCalled).toBe(false);

    fireEvent.click(screen.getByRole("button", { name: "Approve Device" }));
    await waitFor(() => {
      expect(approveCalled).toBe(true);
    });
  });
});
