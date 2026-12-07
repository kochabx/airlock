import { render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { FeedbackProvider } from "./components/feedback.tsx";
import { App } from "./App.tsx";
import { clearCache } from "./lib/api.ts";
import { SessionProvider } from "./lib/session.tsx";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("App RBAC", () => {
  beforeEach(() => {
    clearCache();
    window.location.hash = "#config";
  });

  afterEach(() => {
    vi.restoreAllMocks();
    clearCache();
    window.location.hash = "";
  });

  it("hides YAML 生成 from auditor users in ConfigSwitch", async () => {
    const fetchMock = vi.fn().mockImplementation((url: string) => {
      if (url === "/ui/auth/me") {
        return Promise.resolve(
          jsonResponse({
            username: "auditor1",
            subject: "auditor1",
            source: "local",
            stage: "active",
            roles: ["auditor"],
          }),
        );
      }
      if (url === "/admin/snapshot") {
        return Promise.resolve(jsonResponse({ upstreams: [], exports: [], plugins: [] }));
      }
      if (url === "/status") {
        return Promise.resolve(jsonResponse({ configVersion: "v1", policyVersion: "p1", upstreams: [] }));
      }
      return Promise.resolve(jsonResponse({}, 200));
    });
    vi.stubGlobal("fetch", fetchMock);

    render(
      <FeedbackProvider>
        <SessionProvider>
          <App />
        </SessionProvider>
      </FeedbackProvider>,
    );

    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "配置概览" })).toBeTruthy();
    });
    expect(screen.queryByRole("button", { name: "YAML 生成" })).toBeNull();
  });
});
