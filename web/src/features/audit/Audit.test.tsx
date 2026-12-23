import { QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Audit } from "@/features/audit/Audit.tsx";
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

describe("Audit", () => {
	beforeEach(() => {
		clearCache();
	});

	afterEach(() => {
		vi.restoreAllMocks();
		clearCache();
	});

	it("auto-loads events on mount and filters on submit", async () => {
		let releaseSearch!: () => void;
		const searchPending = new Promise<void>((resolve) => {
			releaseSearch = resolve;
		});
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
			if (url.startsWith("/admin/audit?")) {
				if (url.includes("tool=failing")) {
					return Promise.resolve(jsonResponse({ error: "unavailable" }, 503));
				}
				if (url.includes("tool=sql.exec")) {
					return searchPending.then(() =>
						jsonResponse({
							events: [
								{
									time: "2026-12-08T02:00:00Z",
									trace_id: "tr-sql",
									tool: "sql.exec",
									principal: "bob",
									decision: "deny",
									result: "rejected",
								},
							],
						}),
					);
				}
				return Promise.resolve(
					jsonResponse({
						events: [
							{
								time: "2026-12-08T01:00:00Z",
								trace_id: "tr-k8s",
								tool: "k8s.list",
								principal: "alice",
								decision: "allow",
								result: "success",
							},
						],
					}),
				);
			}
			return Promise.resolve(jsonResponse({}, 404));
		});
		vi.stubGlobal("fetch", fetchMock);

		render(
			<QueryClientProvider client={createQueryClient()}>
				<SessionProvider>
					<FeedbackProvider>
						<Audit />
					</FeedbackProvider>
				</SessionProvider>
			</QueryClientProvider>,
		);

		await waitFor(() => {
			expect(screen.getByText("k8s.list")).toBeTruthy();
		});

		const toolInput = screen.getByPlaceholderText("k8s.pods_list");
		fireEvent.change(toolInput, { target: { value: "sql.exec" } });
		fireEvent.click(screen.getByRole("button", { name: "检索" }));
		expect(
			screen.getByRole("button", { name: "检索" }).getAttribute("aria-busy"),
		).toBe("true");
		expect(screen.getByText("k8s.list")).toBeTruthy();
		releaseSearch();

		await waitFor(() => {
			expect(screen.getByText("sql.exec")).toBeTruthy();
		});

		fireEvent.change(toolInput, { target: { value: "failing" } });
		fireEvent.click(screen.getByRole("button", { name: "检索" }));
		expect(await screen.findByText("检索失败，仍显示上次结果。")).toBeTruthy();
		expect(screen.getByText("sql.exec")).toBeTruthy();
	});

	it("renders error details when selecting an error audit event", async () => {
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
			if (url.startsWith("/admin/audit?")) {
				return Promise.resolve(
					jsonResponse({
						events: [
							{
								time: "2026-12-16T08:57:52Z",
								trace_id: "01a27dff",
								tool: "mongo.list-databases",
								principal: "agent",
								decision: "allow",
								result: "error",
								reason: "read_allowlist",
								error: "context deadline exceeded",
								downstream_ms: 30001,
							},
						],
					}),
				);
			}
			return Promise.resolve(jsonResponse({}, 404));
		});
		vi.stubGlobal("fetch", fetchMock);

		render(
			<QueryClientProvider client={createQueryClient()}>
				<SessionProvider>
					<FeedbackProvider>
						<Audit />
					</FeedbackProvider>
				</SessionProvider>
			</QueryClientProvider>,
		);

		const row = (await screen.findByText("mongo.list-databases")).closest("tr");
		expect(row).toBeTruthy();
		fireEvent.click(row!);

		expect(await screen.findByText("事件详情")).toBeTruthy();
		expect(screen.getByText("错误信息")).toBeTruthy();
		expect(screen.getByText("context deadline exceeded")).toBeTruthy();
	});
});
