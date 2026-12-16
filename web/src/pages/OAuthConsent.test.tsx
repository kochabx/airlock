import { QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { FeedbackProvider } from "../components/feedback.tsx";
import { clearCache } from "../lib/api.ts";
import { createQueryClient } from "../lib/query.ts";
import { SessionProvider, useSession } from "../lib/session.tsx";
import { OAuthConsent } from "./OAuthConsent.tsx";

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

	it("clears the URL hash when GET /oauth/consent fails", async () => {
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

		const replaceSpy = vi.spyOn(window.history, "replaceState");

		render(
			<QueryClientProvider client={createQueryClient()}>
				<SessionProvider>
					<ActiveGate>
						<FeedbackProvider>
							<OAuthConsent />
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
		expect(replaceSpy).toHaveBeenCalledWith(
			null,
			"",
			window.location.pathname + window.location.search,
		);
	});
});
