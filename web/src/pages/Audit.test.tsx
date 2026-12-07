import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { FeedbackProvider } from "../components/feedback.tsx";
import { clearCache } from "../lib/api.ts";
import { SessionProvider } from "../lib/session.tsx";
import { Audit } from "./Audit.tsx";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("Audit", () => {
  beforeEach(() => {
    clearCache();
  });

  afterEach(() => {
    vi.restoreAllMocks();
    clearCache();
  });

  it("auto-loads events on mount and filters on submit", async () => {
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
      if (url.startsWith("/admin/audit?")) {
        if (url.includes("tool=sql.exec")) {
          return Promise.resolve(
            jsonResponse({
              events: [{ time: "2026-12-08T02:00:00Z", trace_id: "tr-sql", tool: "sql.exec", principal: "bob", decision: "deny", result: "rejected" }],
            }),
          );
        }
        return Promise.resolve(
          jsonResponse({
            events: [{ time: "2026-12-08T01:00:00Z", trace_id: "tr-k8s", tool: "k8s.list", principal: "alice", decision: "allow", result: "success" }],
          }),
        );
      }
      return Promise.resolve(jsonResponse({}, 404));
    });
    vi.stubGlobal("fetch", fetchMock);

    render(
      <SessionProvider>
        <FeedbackProvider>
          <Audit />
        </FeedbackProvider>
      </SessionProvider>,
    );

    await waitFor(() => {
      expect(screen.getByText("k8s.list")).toBeTruthy();
    });

    const toolInput = screen.getByPlaceholderText("k8s.pods_list");
    fireEvent.change(toolInput, { target: { value: "sql.exec" } });
    fireEvent.click(screen.getByRole("button", { name: "检索" }));

    await waitFor(() => {
      expect(screen.getByText("sql.exec")).toBeTruthy();
    });
  });
});
