import { QueryClientProvider } from "@tanstack/react-query";
import {
	cleanup,
	fireEvent,
	render,
	screen,
	waitFor,
} from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Registry } from "@/features/registry/Registry.tsx";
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

describe("Registry admin discovery-first exposure UI", () => {
	beforeEach(() => {
		clearCache();
	});

	afterEach(() => {
		cleanup();
		vi.restoreAllMocks();
		vi.unstubAllGlobals();
		clearCache();
	});

	it("supports batch exposure, upstream filter, and ToolExportDrawer save", async () => {
		let savedTool = false;
		let batchPayload: unknown = null;
		let batchTOTP: string | null = null;
		let saveTOTP: string | null = null;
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
				if (url === "/registry") {
					return jsonResponse({
						tools: [
							{
								name: "k8s.pods_log",
								upstream: "k8s",
								protocol: "streamable-http",
								description: "Read pod logs",
								roles: [],
								inputSchema: {
									type: "object",
									properties: { namespace: { type: "string" } },
								},
							},
							{
								name: "grafana.list_datasources",
								upstream: "grafana",
								protocol: "streamable-http",
								description: "List datasources",
								roles: [],
							},
						],
					});
				}
				if (url === "/admin/exports/tools") {
					return jsonResponse({ items: [] });
				}
				if (url === "/admin/exports/tools/batch" && init?.method === "POST") {
					batchPayload = JSON.parse(String(init.body));
					batchTOTP = new Headers(init.headers).get("X-Airlock-TOTP");
					return jsonResponse({ items: [] });
				}
				if (
					url === "/admin/exports/tools/k8s.pods_log" &&
					init?.method === "PUT"
				) {
					savedTool = true;
					saveTOTP = new Headers(init.headers).get("X-Airlock-TOTP");
					return jsonResponse({
						kind: "tool",
						id: "k8s.pods_log",
						priority: 0,
						enabled: true,
						version: 1,
						spec: {
							name: "k8s.pods_log",
							upstream: "k8s",
							tool: "pods_log",
							access: "read",
						},
						createdAt: "2026-12-16T00:00:00Z",
						updatedAt: "2026-12-16T00:00:00Z",
					});
				}
				return jsonResponse({}, 404);
			}),
		);

		render(
			<QueryClientProvider client={createQueryClient()}>
				<SessionProvider>
					<FeedbackProvider>
						<Registry />
					</FeedbackProvider>
				</SessionProvider>
			</QueryClientProvider>,
		);

		const toolBtn = await screen.findByRole("button", { name: "k8s.pods_log" });
		expect(screen.queryByRole("tab", { name: "暴露规则" })).toBeNull();

		// Batch expose via checkbox + optional scope / scopeArg
		const checkbox = screen.getByLabelText("选择 k8s.pods_log");
		fireEvent.click(checkbox);
		const scopeInput = await screen.findByLabelText("批量作用域");
		fireEvent.change(scopeInput, { target: { value: "namespace" } });
		const scopeArgInput = await screen.findByLabelText("批量作用域参数名");
		fireEvent.change(scopeArgInput, { target: { value: "ns" } });
		const batchReadBtn = await screen.findByRole("button", {
			name: "批量暴露为只读 (read)",
		});
		fireEvent.click(batchReadBtn);
		const batchTotpInput = await screen.findByLabelText("第 1 位");
		fireEvent.change(batchTotpInput, { target: { value: "123456" } });

		await waitFor(() => {
			expect(batchPayload).not.toBeNull();
		});
		expect(batchTOTP).toBe("123456");
		expect(batchPayload).toMatchObject({
			items: [
				{
					name: "k8s.pods_log",
					spec: {
						scope: "namespace",
						scopeArg: "ns",
					},
				},
			],
		});

		// Single-row drawer save
		fireEvent.click(toolBtn);
		const readBtn = await screen.findByRole("tab", { name: "只读" });
		fireEvent.click(readBtn);

		const saveBtn = screen.getByRole("button", { name: "保存配置" });
		fireEvent.click(saveBtn);
		const saveTotpInput = await screen.findByLabelText("第 1 位");
		fireEvent.change(saveTotpInput, { target: { value: "123456" } });

		await waitFor(() => {
			expect(savedTool).toBe(true);
		});
		expect(saveTOTP).toBe("123456");
	});

	it("pre-fills aliases, keywords, and scope for rule-exposed tools in ToolExportDrawer", async () => {
		vi.stubGlobal(
			"fetch",
			vi.fn(async (url: string) => {
				if (url === "/ui/auth/me") {
					return jsonResponse({
						username: "admin1",
						subject: "admin1",
						source: "local",
						stage: "active",
						systemRoles: ["admin"],
					});
				}
				if (url === "/registry") {
					return jsonResponse({
						tools: [
							{
								name: "strata.search_content",
								upstream: "strata",
								protocol: "http",
								description: "Search text inside Strata-managed files",
								access: "read",
								scope: "upstream",
								approval: false,
								aliases: ["日志文件检索"],
								keywords: ["报错"],
								timeoutSeconds: 45,
								concurrency: 4,
								maxBytes: 262144,
								secretRef: "env:STRATA_MCP_TOKEN",
								canonical: { kind: "promql", arg: "expr" },
								roles: [],
								available: false,
								status: "restricted",
							},
						],
					});
				}
				if (url === "/admin/exports/tools") {
					return jsonResponse({ items: [] });
				}
				return jsonResponse({}, 404);
			}),
		);

		render(
			<QueryClientProvider client={createQueryClient()}>
				<SessionProvider>
					<FeedbackProvider>
						<Registry />
					</FeedbackProvider>
				</SessionProvider>
			</QueryClientProvider>,
		);

		const toolBtn = await screen.findByRole("button", {
			name: "strata.search_content",
		});
		fireEvent.click(toolBtn);

		const readTab = await screen.findByRole("tab", { name: "只读" });
		expect(readTab.getAttribute("aria-selected")).toBe("true");
		expect(screen.getByText("日志文件检索")).toBeTruthy();
		expect(screen.getByText("报错")).toBeTruthy();
		const scopeInput = screen.getByLabelText(
			"作用域 (scope)",
		) as HTMLInputElement;
		expect(scopeInput.value).toBe("upstream");
		expect(
			(screen.getByLabelText("超时秒数 (timeoutSeconds)") as HTMLInputElement)
				.value,
		).toBe("45");
		expect(
			(screen.getByLabelText("最大并发 (concurrency)") as HTMLInputElement)
				.value,
		).toBe("4");
		expect(
			(screen.getByLabelText("最大字节数 (maxBytes)") as HTMLInputElement)
				.value,
		).toBe("262144");
		expect(
			(screen.getByLabelText("凭据引用 (secretRef)") as HTMLInputElement).value,
		).toBe("env:STRATA_MCP_TOKEN");
		expect(screen.getByLabelText("规范化类型").textContent).toContain("PromQL");
		expect(
			(
				screen.getByLabelText(
					"规范化参数名 (canonical.arg)",
				) as HTMLInputElement
			).value,
		).toBe("expr");
	});
});
