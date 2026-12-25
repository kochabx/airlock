import { QueryClientProvider } from "@tanstack/react-query";
import {
	cleanup,
	fireEvent,
	render,
	screen,
	waitFor,
} from "@testing-library/react";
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

	it("supports sync, upstream filter, and ToolDetailDrawer save", async () => {
		let synced = false;
		let savedSpec = false;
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
				if (url === "/admin/tools/sync" && init?.method === "POST") {
					synced = true;
					return jsonResponse({ added: 1, drifted: 0, approved: 0 });
				}
				return jsonResponse({});
			}),
		);

		const qc = createQueryClient();
		render(
			<QueryClientProvider client={qc}>
				<SessionProvider>
					<FeedbackProvider>
						<Tools />
					</FeedbackProvider>
				</SessionProvider>
			</QueryClientProvider>,
		);

		expect(await screen.findByText("k8s.pods_log")).toBeTruthy();
		expect(await screen.findByText("grafana.list_datasources")).toBeTruthy();

		fireEvent.click(screen.getByRole("button", { name: "同步上游工具" }));
		await waitFor(() => expect(synced).toBe(true));

		fireEvent.click(screen.getByRole("button", { name: "k8s.pods_log" }));
		expect(await screen.findByRole("dialog")).toBeTruthy();

		fireEvent.click(screen.getByRole("button", { name: "保存规格" }));
		await waitFor(() => expect(savedSpec).toBe(true));
	});
});
