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
		vi.unstubAllGlobals();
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
					new Response(
						JSON.stringify({
							since: "2026-12-23T10:00:00Z",
							until: "2026-12-24T10:00:00Z",
							requests: 0,
							dlpFindings: 0,
							estimatedTokens: 0,
							avgLatencyMs: null,
							buckets: [],
						}),
						{
							status: 200,
							headers: { "Content-Type": "application/json" },
						},
					),
				);
			}),
		);

		const { container } = renderWithProviders(<Status pendingCount={2} />);

		expect(await screen.findByText("k8s-prod")).toBeTruthy();
		expect(screen.getByText("漂移暂停")).toBeTruthy();
		expect(screen.getByText("ready")).toBeTruthy();

		// Empty audit events -> baseline flat sparkline for requests/DLP/latency
		const sparkLines = Array.from(
			container.querySelectorAll<SVGPathElement>(".sparkline-line"),
		).map((el) => el.getAttribute("d"));
		expect(sparkLines[0]).toBe("M2 20 L72 20");
		expect(sparkLines[1]).toBe("M2 20 L72 20");
		expect(sparkLines[2]).toBe("M2 20 L72 20");
		expect(sparkLines[3]).toBe("M2 20 L72 20");

		fireEvent.click(screen.getByRole("button", { name: /k8s-prod/ }));
		await waitFor(() => {
			expect(
				screen.getByRole("complementary", { name: "上游服务详情" }),
			).toBeTruthy();
		});
		expect(screen.getByRole("button", { name: "解除暂停" })).toBeTruthy();
	});

	it("renders non-flat sparklines when audit events have varied metrics", async () => {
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
						new Response(JSON.stringify({ upstreams: [] }), {
							status: 200,
							headers: { "Content-Type": "application/json" },
						}),
					);
				}
				return Promise.resolve(
					new Response(
						JSON.stringify({
							window: "24h",
							since: "2026-12-23T10:00:00Z",
							until: "2026-12-24T10:00:00Z",
							requests: 1200,
							dlpFindings: 35,
							estimatedTokens: 4250,
							avgLatencyMs: 200,
							buckets: [
								{
									requests: 300,
									dlpFindings: 5,
									estimatedTokens: 1000,
									avgLatencyMs: 100,
								},
								{
									requests: 600,
									dlpFindings: 20,
									estimatedTokens: 2500,
									avgLatencyMs: 300,
								},
								{
									requests: 300,
									dlpFindings: 10,
									estimatedTokens: 750,
									avgLatencyMs: 200,
								},
							],
						}),
						{ status: 200, headers: { "Content-Type": "application/json" } },
					),
				);
			}),
		);

		const { container } = renderWithProviders(<Status pendingCount={1} />);
		expect(await screen.findByText("200")).toBeTruthy();
		expect(screen.getByText("4,250")).toBeTruthy();

		const sparkLines = Array.from(
			container.querySelectorAll<SVGPathElement>(".sparkline-line"),
		).map((el) => el.getAttribute("d"));
		for (const d of sparkLines) {
			expect(d).toContain("C");
		}
	});

	it("loads status from SSE first without fetching /admin/status", async () => {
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

		const listeners = new Map<string, Array<(e: Event) => void>>();
		const openedUrls: string[] = [];
		class MockEventSource {
			static CLOSED = 2;
			readyState = 1;
			onopen: ((e: Event) => void) | null = null;
			onerror: ((e: Event) => void) | null = null;
			constructor(url: string) {
				openedUrls.push(url);
				listeners.clear();
			}
			addEventListener(type: string, cb: (e: Event) => void) {
				const list = listeners.get(type) ?? [];
				list.push(cb);
				listeners.set(type, list);
			}
			close() {
				this.readyState = 2;
			}
		}
		vi.stubGlobal("EventSource", MockEventSource);

		const fetchMock = vi.fn().mockImplementation(() =>
			Promise.resolve(
				new Response(
					JSON.stringify({
						since: "2026-12-23T10:00:00Z",
						until: "2026-12-24T10:00:00Z",
						requests: 0,
						dlpFindings: 0,
						estimatedTokens: 0,
						avgLatencyMs: null,
						buckets: [],
					}),
					{ status: 200, headers: { "Content-Type": "application/json" } },
				),
			),
		);
		vi.stubGlobal("fetch", fetchMock);

		renderWithProviders(<Status pendingCount={0} />);

		expect(openedUrls).toEqual(["/events?topics=status"]);
		expect(
			fetchMock.mock.calls.some((call) => call[0] === "/admin/status"),
		).toBe(false);

		const payload = JSON.stringify({
			upstreams: [
				{
					name: "sse-mongo",
					transport: "stdio",
					healthy: true,
					driftPaused: false,
					circuit: "closed",
				},
			],
		});
		for (const cb of listeners.get("status") ?? []) {
			cb(new MessageEvent("status", { data: payload }));
		}
		expect(await screen.findByText("sse-mongo")).toBeTruthy();
		expect(
			fetchMock.mock.calls.some((call) => call[0] === "/admin/status"),
		).toBe(false);
	});

	it("falls back to fetching /admin/status when SSE errors", async () => {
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

		let lastSource: MockEventSource | undefined;
		class MockEventSource {
			static CLOSED = 2;
			readyState = 1;
			onopen: ((e: Event) => void) | null = null;
			onerror: ((e: Event) => void) | null = null;
			constructor(_url: string) {
				lastSource = this;
			}
			addEventListener() {}
			close() {
				this.readyState = 2;
			}
		}
		vi.stubGlobal("EventSource", MockEventSource);

		const fetchMock = vi.fn().mockImplementation((url: string) => {
			if (url === "/admin/status") {
				return Promise.resolve(
					new Response(
						JSON.stringify({
							upstreams: [
								{
									name: "fallback-up",
									transport: "http",
									healthy: true,
									driftPaused: false,
									circuit: "closed",
								},
							],
						}),
						{ status: 200, headers: { "Content-Type": "application/json" } },
					),
				);
			}
			return Promise.resolve(
				new Response(
					JSON.stringify({
						since: "2026-12-23T10:00:00Z",
						until: "2026-12-24T10:00:00Z",
						requests: 0,
						dlpFindings: 0,
						estimatedTokens: 0,
						avgLatencyMs: null,
						buckets: [],
					}),
					{ status: 200, headers: { "Content-Type": "application/json" } },
				),
			);
		});
		vi.stubGlobal("fetch", fetchMock);

		renderWithProviders(<Status pendingCount={0} />);

		expect(
			fetchMock.mock.calls.some((call) => call[0] === "/admin/status"),
		).toBe(false);

		lastSource?.onerror?.(new Event("error"));
		expect(await screen.findByText("fallback-up")).toBeTruthy();
	});
});
