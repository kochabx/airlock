import { cleanup, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Account } from "@/features/account/Account.tsx";
import { renderWithProviders } from "@/shared/test/render.tsx";

describe("Account", () => {
	afterEach(() => {
		cleanup();
		vi.restoreAllMocks();
	});

	it("renders account profile, API token issuer, and OAuth sessions", async () => {
		vi.stubGlobal(
			"fetch",
			vi.fn().mockImplementation((url: string) => {
				if (url === "/account") {
					return Promise.resolve(
						new Response(
							JSON.stringify({
								subject: "alice",
								source: "local",
								systemRoles: ["approver"],
								roles: ["k8s-read"],
								scopes: { namespace: ["prod"] },
							}),
							{ status: 200, headers: { "Content-Type": "application/json" } },
						),
					);
				}
				if (url === "/account/tokens") {
					return Promise.resolve(
						new Response(JSON.stringify({ tokens: [] }), {
							status: 200,
							headers: { "Content-Type": "application/json" },
						}),
					);
				}
				if (url === "/account/oauth") {
					return Promise.resolve(
						new Response(JSON.stringify({ sessions: [] }), {
							status: 200,
							headers: { "Content-Type": "application/json" },
						}),
					);
				}
				return Promise.resolve(
					new Response(JSON.stringify({ upstreams: [], grants: [] }), {
						status: 200,
						headers: { "Content-Type": "application/json" },
					}),
				);
			}),
		);

		renderWithProviders(<Account />);
		expect(await screen.findByText("k8s-read")).toBeTruthy();
		expect(screen.getByText("签发 API Token")).toBeTruthy();
		expect(screen.getByText("已授权的客户端")).toBeTruthy();
	});
});
