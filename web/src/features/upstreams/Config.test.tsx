import { cleanup, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Config } from "@/features/upstreams/Config.tsx";
import { useSession } from "@/shared/lib/session.tsx";
import { renderWithProviders } from "@/shared/test/render.tsx";

vi.mock("@/shared/lib/session.tsx", () => ({
	useSession: vi.fn(),
}));

describe("Config (Upstreams)", () => {
	afterEach(() => {
		cleanup();
		vi.restoreAllMocks();
	});

	it("renders configured upstreams and install button for admin", async () => {
		vi.mocked(useSession).mockReturnValue({
			state: {
				status: "active",
				me: {
					username: "admin",
					stage: "active",
					source: "local",
					subject: "admin",
					systemRoles: ["admin"],
				},
			},
			refresh: vi.fn(),
			hasRole: () => true,
		});

		vi.stubGlobal(
			"fetch",
			vi.fn().mockImplementation((url: string) => {
				if (url === "/admin/snapshot") {
					return Promise.resolve(
						new Response(
							JSON.stringify({
								upstreams: [
									{
										name: "k8s",
										transport: "stdio",
										command: "k8s-mcp",
										args: [],
									},
								],
							}),
							{ status: 200, headers: { "Content-Type": "application/json" } },
						),
					);
				}
				return Promise.resolve(
					new Response(JSON.stringify({ upstreams: [] }), {
						status: 200,
						headers: { "Content-Type": "application/json" },
					}),
				);
			}),
		);

		renderWithProviders(<Config />);
		expect(await screen.findByText("k8s")).toBeTruthy();
		expect(screen.getByRole("heading", { name: "上游配置" })).toBeTruthy();
		expect(screen.getByRole("button", { name: "查看工具" })).toBeTruthy();
	});
});
