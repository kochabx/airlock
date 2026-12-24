import { QueryClientProvider } from "@tanstack/react-query";
import {
	cleanup,
	fireEvent,
	render,
	screen,
	waitFor,
} from "@testing-library/react";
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
		cleanup();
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

	it("paginates results and resets to page 1 on new search", async () => {
		const requestedUrls: string[] = [];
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
				requestedUrls.push(url);
				const params = new URLSearchParams(url.split("?")[1]);
				const offset = Number(params.get("offset") ?? "0");
				const tool = params.get("tool") ?? "";
				if (tool === "k8s.scale") {
					return Promise.resolve(
						jsonResponse({
							events: [
								{
									time: "2026-12-16T09:00:00Z",
									trace_id: "tr-scale",
									tool: "k8s.scale",
									principal: "agent",
									decision: "allow",
									result: "success",
								},
							],
							total: 1,
							limit: 50,
							offset: 0,
						}),
					);
				}
				if (offset === 50) {
					return Promise.resolve(
						jsonResponse({
							events: [
								{
									time: "2026-12-16T08:00:00Z",
									trace_id: "tr-p2",
									tool: "strata.read_file",
									principal: "agent",
									decision: "allow",
									result: "success",
								},
							],
							total: 120,
							limit: 50,
							offset: 50,
						}),
					);
				}
				return Promise.resolve(
					jsonResponse({
						events: [
							{
								time: "2026-12-16T08:50:00Z",
								trace_id: "tr-p1",
								tool: "strata.search_content",
								principal: "agent",
								decision: "allow",
								result: "success",
							},
						],
						total: 120,
						limit: 50,
						offset: 0,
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

		expect(await screen.findByText("strata.search_content")).toBeTruthy();
		expect(screen.getByText("共 120 条 · 第 1–1 条")).toBeTruthy();

		fireEvent.click(screen.getByRole("button", { name: "下一页" }));
		expect(await screen.findByText("strata.read_file")).toBeTruthy();
		expect(screen.getByText("共 120 条 · 第 51–51 条")).toBeTruthy();
		expect(requestedUrls.some((u) => u.includes("offset=50"))).toBe(true);

		fireEvent.click(screen.getByRole("button", { name: "上一页" }));
		expect(await screen.findByText("strata.search_content")).toBeTruthy();

		fireEvent.click(screen.getByRole("button", { name: "3" }));
		await waitFor(() => {
			expect(requestedUrls.some((u) => u.includes("offset=100"))).toBe(true);
		});

		const toolInput = screen.getByPlaceholderText("k8s.pods_list");
		fireEvent.change(toolInput, { target: { value: "k8s.scale" } });
		fireEvent.click(screen.getByRole("button", { name: "检索" }));
		expect(await screen.findByText("k8s.scale")).toBeTruthy();
		expect(screen.getByText("共 1 条 · 第 1–1 条")).toBeTruthy();
	});

	it("toggles advanced filters, shows active count badge, toggles hidePre, and resets", async () => {
		const requestedUrls: string[] = [];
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
				requestedUrls.push(url);
				return Promise.resolve(
					jsonResponse({
						events: [
							{
								time: "2026-12-16T08:50:00Z",
								trace_id: "tr-adv",
								tool: "k8s.pods_list",
								principal: "sre-agent",
								decision: "allow",
								result: "success",
							},
						],
						total: 1,
						limit: 50,
						offset: 0,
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

		expect(await screen.findByText("k8s.pods_list")).toBeTruthy();

		fireEvent.click(screen.getByRole("button", { name: "高级筛选" }));

		const subjectInput = screen.getByLabelText("主体") as HTMLInputElement;
		const outcomeInput = screen.getByLabelText("结果") as HTMLInputElement;
		const traceIdInput = screen.getByLabelText("Trace ID") as HTMLInputElement;
		const planIdInput = screen.getByLabelText("计划 ID") as HTMLInputElement;
		expect(outcomeInput).toBeTruthy();
		expect(planIdInput).toBeTruthy();

		const hidePreBtn = screen.getByRole("button", { name: "仅看执行结果" });
		expect(hidePreBtn.getAttribute("aria-pressed")).toBe("true");

		fireEvent.change(subjectInput, { target: { value: "sre-agent" } });
		fireEvent.change(traceIdInput, { target: { value: "tr-adv" } });
		const activeAdvBtn = screen.getByRole("button", {
			name: "收起筛选（已启用 2 项）",
		});
		expect(activeAdvBtn.textContent).toContain("2");

		fireEvent.click(hidePreBtn);
		expect(hidePreBtn.getAttribute("aria-pressed")).toBe("false");
		await waitFor(() => {
			expect(requestedUrls.some((u) => !u.includes("hidePre=true"))).toBe(true);
		});

		fireEvent.click(screen.getByRole("button", { name: "重置" }));
		expect(subjectInput.value).toBe("");
		expect(traceIdInput.value).toBe("");
		expect(
			screen.queryByRole("button", { name: "收起筛选（已启用 2 项）" }),
		).toBeNull();
		expect(hidePreBtn.getAttribute("aria-pressed")).toBe("true");
	});

	it("maps result status pills to rose, amber, and sage tones", async () => {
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
								time: "2026-12-16T09:04:00Z",
								trace_id: "tr-1",
								tool: "t.downstream",
								principal: "agent",
								decision: "allow",
								result: "downstream_error",
							},
							{
								time: "2026-12-16T09:03:00Z",
								trace_id: "tr-2",
								tool: "t.err",
								principal: "agent",
								decision: "allow",
								result: "error",
							},
							{
								time: "2026-12-16T09:02:00Z",
								trace_id: "tr-3",
								tool: "t.limit",
								principal: "agent",
								decision: "allow",
								result: "rate_limited",
							},
							{
								time: "2026-12-16T09:01:00Z",
								trace_id: "tr-4",
								tool: "t.ok",
								principal: "agent",
								decision: "allow",
								result: "success",
							},
						],
						total: 4,
						limit: 50,
						offset: 0,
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

		expect(
			(await screen.findByText("下游错误")).closest(".status-pill")?.className,
		).toContain("tone-rose");
		expect(
			screen.getByText("网关错误").closest(".status-pill")?.className,
		).toContain("tone-rose");
		expect(
			screen.getByText("限流").closest(".status-pill")?.className,
		).toContain("tone-amber");
		expect(
			screen.getByText("成功").closest(".status-pill")?.className,
		).toContain("tone-sage");
	});
});
