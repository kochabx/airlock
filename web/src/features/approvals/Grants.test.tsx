import { QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { GrantReview } from "@/features/approvals/Grants.tsx";
import { clearCache } from "@/shared/api/client.ts";
import { SessionProvider } from "@/shared/lib/session.tsx";
import { createQueryClient } from "@/shared/query/client.ts";
import { FeedbackProvider } from "@/shared/ui/feedback.tsx";

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { "Content-Type": "application/json" },
	});
}

describe("GrantReview", () => {
	beforeEach(() => {
		clearCache();
	});

	afterEach(() => {
		vi.restoreAllMocks();
		clearCache();
	});

	it("loads grants and discards stale response on refresh", async () => {
		let call = 0;
		let resolveFirst!: (r: Response) => void;
		let resolveSecond!: (r: Response) => void;

		const fetchMock = vi.fn().mockImplementation((url: string) => {
			if (url === "/ui/auth/me") {
				return Promise.resolve(
					jsonResponse({
						username: "approver1",
						subject: "approver1",
						source: "local",
						stage: "active",
						systemRoles: ["approver"],
					}),
				);
			}
			if (url === "/grants") {
				call++;
				if (call === 1) {
					return new Promise<Response>((resolve) => {
						resolveFirst = resolve;
					});
				}
				return new Promise<Response>((resolve) => {
					resolveSecond = resolve;
				});
			}
			return Promise.resolve(jsonResponse({}, 404));
		});
		vi.stubGlobal("fetch", fetchMock);

		render(
			<QueryClientProvider client={createQueryClient()}>
				<SessionProvider>
					<FeedbackProvider>
						<GrantReview />
					</FeedbackProvider>
				</SessionProvider>
			</QueryClientProvider>,
		);

		await screen.findByRole("button", { name: "刷新" });
		resolveFirst(
			jsonResponse({
				grants: [
					{
						id: "g-initial",
						state: "pending",
						subject: "bob",

						upstreams: ["sql"],
						ttlSeconds: 1800,
						reason: "initial-grant-reason",
						requestedBy: "bob",
						created: "2026-12-08T00:00:00Z",
						expires: "2099-12-08T02:00:00Z",
					},
				],
			}),
		);

		await waitFor(() => {
			expect(screen.getByText("initial-grant-reason")).toBeTruthy();
		});

		fireEvent.click(screen.getByRole("button", { name: "刷新" }));
		await waitFor(() => {
			expect(typeof resolveSecond).toBe("function");
		});

		resolveSecond(
			jsonResponse({
				grants: [
					{
						id: "g-fresh",
						state: "pending",
						subject: "alice",

						upstreams: ["k8s"],
						ttlSeconds: 3600,
						reason: "fresh-grant-reason",
						requestedBy: "alice",
						created: "2026-12-08T01:00:00Z",
						expires: "2099-12-08T02:00:00Z",
					},
				],
			}),
		);

		await waitFor(() => {
			expect(screen.getByText("fresh-grant-reason")).toBeTruthy();
			expect(screen.queryByText("initial-grant-reason")).toBeNull();
		});
	});
});
