import { QueryClientProvider } from "@tanstack/react-query";
import {
	cleanup,
	fireEvent,
	render,
	screen,
	waitFor,
} from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { FeedbackProvider } from "../components/feedback.tsx";
import { clearCache } from "../lib/api.ts";
import { createQueryClient } from "../lib/query.ts";
import { SessionProvider } from "../lib/session.tsx";
import { Registry } from "./Registry.tsx";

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
		expect(
			screen.getByRole("button", { name: "导入 / 导出 YAML" }),
		).toBeTruthy();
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
});
