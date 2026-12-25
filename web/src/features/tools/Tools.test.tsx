import { QueryClientProvider } from "@tanstack/react-query";
import {
	cleanup,
	fireEvent,
	render,
	screen,
	waitFor,
	within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Tools } from "@/features/tools/Tools.tsx";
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

describe("Registry unified catalog UI", () => {
	beforeEach(() => {
		clearCache();
	});

	afterEach(() => {
		cleanup();
		vi.restoreAllMocks();
		vi.unstubAllGlobals();
		clearCache();
	});

	it("supports upstream filter, ToolDetailDrawer save, and batch approve", async () => {
		let savedSpec = false;
		let batchApprovedItems: unknown[] = [];
		vi.stubGlobal(
			"fetch",
			vi.fn(async (url: string, init?: RequestInit) => {
				if (url === "/ui/auth/me") {
					return jsonResponse({
						username: "admin1",
						subject: "admin1",
						source: "local",
						stage: "active",
						systemRoles: ["admin"],
					});
				}
				if (url === "/tools") {
					return jsonResponse({
						tools: [
							{
								name: "k8s.pods_log",
								upstream: "k8s",
								downstream: "pods_log",
								protocol: "mcp-http",
								state: "active",
								description: "Read pod logs",
								access: "read",
								scope: "namespace",
								approval: false,
								roles: [],
								available: true,
								inputSchema: {
									type: "object",
									properties: { namespace: { type: "string" } },
								},
							},
						],
					});
				}
				if (url === "/admin/tools") {
					return jsonResponse({
						tools: [
							{
								upstream: "k8s",
								downstream: "pods_log",
								exposedName: "k8s.pods_log",
								state: "active",
								version: 1,
								discoveredAt: "2026-12-25T00:00:00Z",
								spec: {
									exposedName: "k8s.pods_log",
									access: "read",
									scope: "namespace",
								},
							},
							{
								upstream: "grafana",
								downstream: "list_datasources",
								exposedName: "grafana.list_datasources",
								state: "discovered",
								version: 1,
								discoveredAt: "2026-12-25T00:00:00Z",
								spec: { access: "read" },
							},
						],
					});
				}
				if (url === "/admin/snapshot") {
					return jsonResponse({
						upstreams: [
							{ name: "k8s", transport: "mcp-http" },
							{ name: "grafana", transport: "mcp-http" },
						],
					});
				}
				if (url === "/admin/tools/k8s/pods_log" && init?.method === "PUT") {
					savedSpec = true;
					return jsonResponse({
						upstream: "k8s",
						downstream: "pods_log",
						exposedName: "k8s.pods_log",
						state: "active",
						version: 2,
						discoveredAt: "2026-12-25T00:00:00Z",
						spec: {
							exposedName: "k8s.pods_log",
							access: "read",
							scope: "namespace",
						},
					});
				}
				if (url === "/admin/tools/k8s/pods_log") {
					return jsonResponse({
						tool: {
							upstream: "k8s",
							downstream: "pods_log",
							exposedName: "k8s.pods_log",
							state: "active",
							version: 1,
							discoveredAt: "2026-12-25T00:00:00Z",
							spec: {
								exposedName: "k8s.pods_log",
								access: "read",
								scope: "namespace",
							},
							approvedDescriptor: {
								name: "pods_log",
								description: "Read pod logs",
								inputSchema: {
									type: "object",
									properties: { namespace: { type: "string" } },
								},
							},
						},
						variants: [],
					});
				}
				if (url === "/admin/tools/grafana/list_datasources") {
					return jsonResponse({
						tool: {
							upstream: "grafana",
							downstream: "list_datasources",
							exposedName: "grafana.list_datasources",
							state: "discovered",
							version: 1,
							discoveredAt: "2026-12-25T00:00:00Z",
							pendingSha256: "abc123def456",
							spec: { access: "read" },
							pendingDescriptor: {
								name: "list_datasources",
								description: "List Grafana datasources",
								inputSchema: { type: "object", properties: {} },
							},
						},
						variants: [],
					});
				}
				if (url === "/admin/tools/approve" && init?.method === "POST") {
					const parsed = JSON.parse(String(init.body ?? "{}")) as {
						items?: unknown[];
					};
					batchApprovedItems = parsed.items ?? [];
					return jsonResponse({
						approved: [
							{
								upstream: "grafana",
								downstream: "list_datasources",
								exposedName: "grafana.list_datasources",
								state: "active",
								version: 2,
								discoveredAt: "2026-12-25T00:00:00Z",
								spec: { access: "read" },
							},
						],
						failed: [],
					});
				}
				return jsonResponse({});
			}),
		);

		const qc = createQueryClient();
		render(
			<QueryClientProvider client={qc}>
				<MemoryRouter>
					<SessionProvider>
						<FeedbackProvider>
							<Tools />
						</FeedbackProvider>
					</SessionProvider>
				</MemoryRouter>
			</QueryClientProvider>,
		);

		expect(await screen.findByText("k8s.pods_log")).toBeTruthy();
		expect(await screen.findByText("grafana.list_datasources")).toBeTruthy();
		expect(screen.queryByRole("button", { name: "同步上游工具" })).toBeNull();
		expect(screen.queryByRole("button", { name: "快照导入/导出" })).toBeNull();

		const pendingTab = screen.getByRole("tab", { name: /待审核/ });
		expect(pendingTab.textContent).toContain("1");
		fireEvent.click(pendingTab);
		expect(screen.queryByText("k8s.pods_log")).toBeNull();
		expect(screen.getByText("grafana.list_datasources")).toBeTruthy();
		fireEvent.click(screen.getByRole("tab", { name: "工具目录" }));
		expect(screen.getByText("k8s.pods_log")).toBeTruthy();

		fireEvent.click(screen.getByRole("button", { name: "k8s.pods_log" }));
		expect(await screen.findByRole("dialog")).toBeTruthy();

		fireEvent.click(screen.getByRole("button", { name: "保存规格" }));
		await waitFor(() => expect(savedSpec).toBe(true));

		fireEvent.click(
			within(screen.getByRole("dialog")).getAllByRole("button", {
				name: "关闭",
			})[0],
		);
		const reviewBtn = screen.getByRole("button", { name: "审核" });
		fireEvent.click(reviewBtn);
		expect(
			await screen.findByRole("button", { name: "批准并启用" }),
		).toBeTruthy();
		fireEvent.click(
			within(screen.getByRole("dialog")).getAllByRole("button", {
				name: "关闭",
			})[0],
		);

		fireEvent.click(
			screen.getByRole("checkbox", { name: "选择 grafana.list_datasources" }),
		);
		fireEvent.click(screen.getByRole("button", { name: "批量批准 (1)" }));
		await waitFor(() => expect(batchApprovedItems).toHaveLength(1));
		await waitFor(() =>
			expect(screen.queryByRole("button", { name: "批量批准 (1)" })).toBeNull(),
		);
	});
});
