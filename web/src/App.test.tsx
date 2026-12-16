import { QueryClientProvider } from "@tanstack/react-query";
import {
	cleanup,
	fireEvent,
	render,
	screen,
	waitFor,
	within,
} from "@testing-library/react";
import { HashRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App.tsx";
import { FeedbackProvider } from "./components/feedback.tsx";
import { clearCache } from "./lib/api.ts";
import { createQueryClient } from "./lib/query.ts";
import { SessionProvider } from "./lib/session.tsx";

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { "Content-Type": "application/json" },
	});
}

describe("App RBAC", () => {
	beforeEach(() => {
		clearCache();
		window.location.hash = "#config";
	});

	afterEach(() => {
		cleanup();
		vi.unstubAllGlobals();
		vi.restoreAllMocks();
		clearCache();
		window.location.hash = "";
	});

	it("allows auditors to view 运行治理 and hides 导出 YAML", async () => {
		const fetchMock = vi.fn().mockImplementation((url: string) => {
			if (url === "/ui/auth/me") {
				return Promise.resolve(
					jsonResponse({
						username: "auditor1",
						subject: "auditor1",
						source: "local",
						stage: "active",
						systemRoles: ["auditor"],
					}),
				);
			}
			if (url === "/admin/snapshot") {
				return Promise.resolve(
					jsonResponse({ upstreams: [], exports: [], plugins: [] }),
				);
			}
			if (url === "/admin/status") {
				return Promise.resolve(
					jsonResponse({
						configVersion: "v1",
						policyVersion: "p1",
						upstreams: [],
					}),
				);
			}
			return Promise.resolve(jsonResponse({}, 200));
		});
		vi.stubGlobal("fetch", fetchMock);

		render(
			<QueryClientProvider client={createQueryClient()}>
				<HashRouter>
					<FeedbackProvider>
						<SessionProvider>
							<App />
						</SessionProvider>
					</FeedbackProvider>
				</HashRouter>
			</QueryClientProvider>,
		);

		await waitFor(() => {
			expect(screen.getByRole("heading", { name: "上游配置" })).toBeTruthy();
		});
		expect(screen.queryByRole("button", { name: "导出 YAML" })).toBeNull();
		expect(screen.getByRole("button", { name: "运行治理" })).toBeTruthy();
	});

	it("shows 运行治理 in sidebar and opens 导出 YAML modal for admin users", async () => {
		let resolveManaged!: (response: Response) => void;
		const managed = new Promise<Response>((resolve) => {
			resolveManaged = resolve;
		});
		let resolveCapabilities!: (response: Response) => void;
		const capabilities = new Promise<Response>((resolve) => {
			resolveCapabilities = resolve;
		});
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
			if (url === "/admin/snapshot") {
				return Promise.resolve(
					jsonResponse({
						upstreams: [{ name: "mongo", source: "db", transport: "stdio" }],
						exports: [],
						plugins: [],
					}),
				);
			}
			if (url === "/admin/upstreams/capabilities") {
				return capabilities;
			}
			if (url === "/admin/upstreams") return managed;
			if (url === "/admin/status") {
				return Promise.resolve(
					jsonResponse({
						configVersion: "v1",
						policyVersion: "p1",
						upstreams: [],
					}),
				);
			}
			return Promise.resolve(jsonResponse({}, 200));
		});
		vi.stubGlobal("fetch", fetchMock);

		render(
			<QueryClientProvider client={createQueryClient()}>
				<HashRouter>
					<FeedbackProvider>
						<SessionProvider>
							<App />
						</SessionProvider>
					</FeedbackProvider>
				</HashRouter>
			</QueryClientProvider>,
		);

		await waitFor(() => {
			expect(
				fetchMock.mock.calls.some(([path]) => path === "/admin/upstreams"),
			).toBe(true);
		});
		expect(screen.queryByText("mongo")).toBeNull();
		resolveManaged(
			jsonResponse({
				upstreams: [
					{
						name: "mongo",
						upstream: { transport: "stdio" },
						enabled: true,
						version: 2,
						secretKeys: ["MONGO_CONNECTION"],
					},
				],
			}),
		);
		expect(await screen.findByRole("button", { name: "编辑" })).toBeTruthy();
		expect(screen.getByText("mongo")).toBeTruthy();
		expect(screen.getByText("MONGO_CONNECTION")).toBeTruthy();
		expect(
			fetchMock.mock.calls.some(
				([path]) => path === "/admin/upstreams/capabilities",
			),
		).toBe(false);
		expect(screen.getByRole("button", { name: "运行治理" })).toBeTruthy();
		const exportBtn = screen.getByRole("button", { name: "导出 YAML" });
		fireEvent.click(exportBtn);
		const exportDialog = screen.getByRole("dialog", { name: "导出 YAML" });
		expect(
			await within(exportDialog).findByRole("heading", { name: "Upstream" }),
		).toBeTruthy();
		fireEvent.click(within(exportDialog).getByRole("button", { name: "关闭" }));

		fireEvent.click(screen.getByRole("button", { name: "编辑" }));
		await waitFor(() => {
			expect(
				fetchMock.mock.calls.some(
					([path]) => path === "/admin/upstreams/capabilities",
				),
			).toBe(true);
		});
		resolveCapabilities(jsonResponse({ enabled: true }));
		expect(await screen.findByDisplayValue("mongo")).toBeTruthy();
	});

	it("renders upstreams and 安装上游 on first open after hovering 上游配置", async () => {
		window.location.hash = "#status";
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
			if (url === "/admin/status") {
				return Promise.resolve(
					jsonResponse({
						configVersion: "v1",
						policyVersion: "p1",
						upstreams: [],
					}),
				);
			}
			if (url === "/admin/snapshot") {
				return Promise.resolve(
					jsonResponse({
						upstreams: [
							{
								name: "grafana",
								source: "yaml",
								transport: "http",
								endpoint: "https://mcp.example/grafana",
							},
						],
						exports: [],
						plugins: [],
					}),
				);
			}
			if (url === "/admin/upstreams") {
				return Promise.resolve(jsonResponse({ upstreams: [] }));
			}
			return Promise.resolve(jsonResponse({}, 200));
		});
		vi.stubGlobal("fetch", fetchMock);

		render(
			<QueryClientProvider client={createQueryClient()}>
				<HashRouter>
					<FeedbackProvider>
						<SessionProvider>
							<App />
						</SessionProvider>
					</FeedbackProvider>
				</HashRouter>
			</QueryClientProvider>,
		);

		const navBtn = await screen.findByRole("button", { name: "上游配置" });
		fireEvent.mouseEnter(navBtn);
		fireEvent.focus(navBtn);
		fireEvent.click(navBtn);
		fireEvent(window, new PopStateEvent("popstate"));

		expect(await screen.findByText("grafana")).toBeTruthy();
		expect(screen.getByRole("button", { name: "安装上游" })).toBeTruthy();
	});
});
