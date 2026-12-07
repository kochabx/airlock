import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { FeedbackProvider } from "../components/feedback.tsx";
import { clearCache } from "../lib/api.ts";
import { SessionProvider } from "../lib/session.tsx";
import { Exports } from "./Exports.tsx";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("Exports filter race", () => {
  beforeEach(() => {
    clearCache();
  });

  afterEach(() => {
    vi.restoreAllMocks();
    clearCache();
  });

  it("discards stale pending filter results when switching to approved", async () => {
    let resolvePending!: (r: Response) => void;
    let resolveApprovedFilter!: (r: Response) => void;

    const fetchMock = vi.fn().mockImplementation((url: string) => {
      if (url === "/ui/auth/me") {
        return Promise.resolve(
          jsonResponse({
            username: "admin1",
            subject: "admin1",
            source: "local",
            stage: "active",
            roles: ["admin"],
          }),
        );
      }
      if (url === "/exports?state=pending") {
        return new Promise<Response>((resolve) => {
          resolvePending = resolve;
        });
      }
      if (url === "/exports?state=approved") {
        // First call is for the live map alongside pending; second is when user switches filter to approved.
        return new Promise<Response>((resolve) => {
          resolveApprovedFilter = resolve;
        });
      }
      return Promise.resolve(jsonResponse({}, 404));
    });
    vi.stubGlobal("fetch", fetchMock);

    render(
      <SessionProvider>
        <FeedbackProvider>
          <Exports onPending={() => undefined} />
        </FeedbackProvider>
      </SessionProvider>,
    );

    // Switch filter via Select ("审核状态") to "已批准" before initial pending load resolves.
    const selectBtn = await screen.findByRole("button", { name: "审核状态" });
    fireEvent.click(selectBtn);
    const approvedOpt = await screen.findByRole("option", { name: "已批准" });
    fireEvent.click(approvedOpt);

    resolveApprovedFilter(
      jsonResponse({
        reviews: [
          {
            id: "rev-approved",
            upstream: "k8s",
            tool: "fresh.approved.tool",
            sha256: "aaa",
            state: "approved",
            descriptor: {},
            discovered: "2026-12-08T01:00:00Z",
          },
        ],
      }),
    );

    await waitFor(() => {
      expect(screen.getByText(/fresh\.approved\.tool/)).toBeTruthy();
    });

    // Now the stale pending response resolves; it must NOT overwrite the approved list.
    resolvePending(
      jsonResponse({
        reviews: [
          {
            id: "rev-pending",
            upstream: "k8s",
            tool: "stale.pending.tool",
            sha256: "bbb",
            state: "pending",
            descriptor: {},
            discovered: "2026-12-08T00:00:00Z",
          },
        ],
      }),
    );

    await waitFor(() => {
      expect(screen.queryByText(/stale\.pending\.tool/)).toBeNull();
      expect(screen.getByText(/fresh\.approved\.tool/)).toBeTruthy();
    });
  });
});
