import { QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Users } from "@/features/users/Users.tsx";
import { clearCache } from "@/shared/api/client.ts";
import { SessionProvider, useSession } from "@/shared/lib/session.tsx";
import { createQueryClient } from "@/shared/query/client.ts";
import { FeedbackProvider } from "@/shared/ui/feedback.tsx";

function ActiveGate({ children }: { children: ReactNode }) {
	const { state } = useSession();
	return state.status === "active" ? children : null;
}

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { "Content-Type": "application/json" },
	});
}

describe("Users", () => {
	beforeEach(() => {
		clearCache();
	});

	afterEach(() => {
		vi.restoreAllMocks();
		clearCache();
	});

	it("switches between user and service accounts and opens UserEditor", async () => {
		const fetchMock = vi.fn().mockImplementation((url: string) => {
			if (url === "/ui/auth/me") {
				return Promise.resolve(
					jsonResponse({
						username: "admin1",
						subject: "admin1",
						source: "local",
						stage: "active",
						systemRoles: ["admin"],
					}),
				);
			}
			if (url === "/admin/users") {
				return Promise.resolve(
					jsonResponse({
						users: [
							{
								username: "alice",
								source: "local",
								kind: "user",
								systemRoles: ["approver"],
							},
							{
								username: "ci-bot",
								source: "local",
								kind: "service",
								roles: [],
							},
						],
					}),
				);
			}
			if (url === "/admin/tokens") {
				return Promise.resolve(jsonResponse({ tokens: [] }));
			}
			if (url === "/admin/users/options") {
				return Promise.resolve(
					jsonResponse({
						roles: ["readonly"],

						scopes: { namespace: ["default"] },
						roleScopes: { readonly: ["namespace"] },
						systemRoles: ["approver", "admin"],
					}),
				);
			}
			return Promise.resolve(jsonResponse({}, 404));
		});
		vi.stubGlobal("fetch", fetchMock);

		render(
			<QueryClientProvider client={createQueryClient()}>
				<SessionProvider>
					<ActiveGate>
						<FeedbackProvider>
							<Users />
						</FeedbackProvider>
					</ActiveGate>
				</SessionProvider>
			</QueryClientProvider>,
		);

		await waitFor(() => {
			expect(screen.getByText("alice")).toBeTruthy();
		});
		expect(screen.queryByText("ci-bot")).toBeNull();

		fireEvent.keyDown(screen.getByRole("tab", { name: /用户账户/ }), {
			key: "ArrowRight",
		});
		expect(
			screen
				.getByRole("tab", { name: /服务账户/ })
				.getAttribute("aria-selected"),
		).toBe("true");
		expect(screen.getByText("ci-bot")).toBeTruthy();
		expect(screen.queryByText("alice")).toBeNull();

		fireEvent.click(screen.getByRole("button", { name: "新建服务账户" }));
		await waitFor(() => {
			expect(
				screen.getByRole("heading", { name: "新建服务账户" }),
			).toBeTruthy();
		});
	});
});
