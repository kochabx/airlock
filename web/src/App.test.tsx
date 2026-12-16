import { QueryClientProvider } from "@tanstack/react-query";
import {
	cleanup,
	fireEvent,
	render,
	screen,
	waitFor,
} from "@testing-library/react";
import { HashRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { FeedbackProvider } from "./components/feedback.tsx";
import { App } from "./App.tsx";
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
						staffRoles: ["auditor"],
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
		const fetchMock = vi.fn().mockImplementation((url: string) => {
			if (url === "/ui/auth/me") {
				return Promise.resolve(
					jsonResponse({
						username: "admin1",
						subject: "admin1",
						source: "local",
						stage: "active",
						staffRoles: ["admin"],
					}),
				);
			}
			if (url === "/admin/snapshot") {
				return Promise.resolve(
					jsonResponse({ upstreams: [], exports: [], plugins: [] }),
				);
			}
			if (url === "/admin/upstreams/capabilities") {
				return Promise.resolve(jsonResponse({ enabled: false }));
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
		expect(screen.getByRole("button", { name: "运行治理" })).toBeTruthy();
		const exportBtn = screen.getByRole("button", { name: "导出 YAML" });
		fireEvent.click(exportBtn);
		expect(screen.getByRole("dialog", { name: "导出 YAML" })).toBeTruthy();
	});
});
