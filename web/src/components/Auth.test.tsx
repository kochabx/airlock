import { render, screen, waitFor } from "@testing-library/react";
import { StrictMode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SessionProvider } from "../lib/session.tsx";
import { SignIn } from "./Auth.tsx";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("SignIn StrictMode TOTP enroll", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("issues only one POST /ui/auth/totp/enroll under React.StrictMode", async () => {
    const fetchMock = vi.fn().mockImplementation((url: string) => {
      if (url === "/ui/auth/me") {
        return Promise.resolve(jsonResponse({ authenticated: false }));
      }
      if (url === "/ui/auth/totp/enroll") {
        return Promise.resolve(
          jsonResponse({
            qr: "data:image/png;base64,iVBORw0KGgo=",
            secret: "JBSWY3DPEHPK3PXP",
            account: "alice@airlock",
          }),
        );
      }
      return Promise.resolve(jsonResponse({}, 404));
    });
    vi.stubGlobal("fetch", fetchMock);

    render(
      <StrictMode>
        <SessionProvider>
          <SignIn
            pending={{
              username: "alice",
              subject: "alice",
              source: "local",
              stage: "pending",
              next: "enroll_totp",
            }}
          />
        </SessionProvider>
      </StrictMode>,
    );

    await waitFor(() => {
      expect(screen.getByText("JBSWY3DPEHPK3PXP")).toBeTruthy();
    });

    const enrollCalls = fetchMock.mock.calls.filter(([url]) => url === "/ui/auth/totp/enroll");
    expect(enrollCalls).toHaveLength(1);
  });
});
