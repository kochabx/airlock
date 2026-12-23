import { QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { HashRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { OAuthConsent } from "@/features/oauth/OAuthConsent.tsx";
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

describe("OAuthConsent", () => {
	afterEach(() => {
		vi.restoreAllMocks();
		clearCache();
		window.location.hash = "";
	});

	it("clears the authorization parameters when GET /oauth/consent fails", async () => {
		clearCache();
		window.location.hash =
			"#/oauth?client_id=c1&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&response_type=code&code_challenge=abc&code_challenge_method=S256";

		const fetchMock = vi.fn().mockImplementation((url: string) => {
			if (url === "/ui/auth/me") {
				return Promise.resolve(
					jsonResponse({
						username: "alice",
						subject: "alice",
						source: "local",
						stage: "active",
						systemRoles: ["approver"],
					}),
				);
			}
			if (url.startsWith("/oauth/consent?")) {
				return Promise.resolve(
					jsonResponse(
						{ error: "invalid_request", message: "bad client" },
						400,
					),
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
							<HashRouter>
								<OAuthConsent />
							</HashRouter>
						</FeedbackProvider>
					</ActiveGate>
				</SessionProvider>
			</QueryClientProvider>,
		);

		await waitFor(() => {
			expect(screen.getAllByText(/bad client|请求无效/).length).toBeGreaterThan(
				0,
			);
		});
		await waitFor(() => expect(window.location.hash).toBe("#/oauth"));
	});
});
