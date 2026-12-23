import { cleanup, fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Status } from "@/features/status/Status.tsx";
import { useSession } from "@/shared/lib/session.tsx";
import { renderWithProviders } from "@/shared/test/render.tsx";

vi.mock("@/shared/lib/session.tsx", () => ({
	useSession: vi.fn(),
}));

describe("Status", () => {
	afterEach(() => {
		cleanup();
		vi.restoreAllMocks();
	});

	it("renders KPIs, topology, upstream list, and stderr console from status & SSE", async () => {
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
				if (url === "/admin/status") {
					return Promise.resolve(
						new Response(
							JSON.stringify({
								upstreams: [
									{
										name: "k8s-prod",
										transport: "stdio",
										healthy: true,
										driftPaused: true,
										circuit: "closed",
										stderr: {
											lines: [
												{
													seq: 1,
													time: "2026-12-23T06:00:00Z",
													line: "ready",
												},
											],
										},
									},
								],
								sync: {
									state: "synced",
									syncedReplicas: 1,
									totalReplicas: 1,
								},
							}),
							{ status: 200, headers: { "Content-Type": "application/json" } },
						),
					);
				}
				return Promise.resolve(
					new Response(JSON.stringify({ events: [] }), {
						status: 200,
						headers: { "Content-Type": "application/json" },
					}),
				);
			}),
		);

		renderWithProviders(<Status pendingCount={2} />);

		expect(await screen.findByText("k8s-prod")).toBeTruthy();
		expect(screen.getByText("漂移暂停")).toBeTruthy();
		expect(screen.getByText("ready")).toBeTruthy();

		fireEvent.click(screen.getByRole("button", { name: /k8s-prod/ }));
		await waitFor(() => {
			expect(
				screen.getByRole("complementary", { name: "上游服务详情" }),
			).toBeTruthy();
		});
		expect(screen.getByRole("button", { name: "解除暂停" })).toBeTruthy();
	});
});
