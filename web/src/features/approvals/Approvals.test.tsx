import { QueryClientProvider } from "@tanstack/react-query";
import {
	cleanup,
	fireEvent,
	render,
	screen,
	waitFor,
} from "@testing-library/react";
import type { ReactNode } from "react";
import { HashRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "@/app/App.tsx";
import { Approvals } from "@/features/approvals/Approvals.tsx";
import { clearCache } from "@/shared/api/client.ts";
import { SessionProvider, useSession } from "@/shared/lib/session.tsx";
import type { Plan } from "@/shared/lib/types.ts";
import { createQueryClient } from "@/shared/query/client.ts";
import { FeedbackProvider } from "@/shared/ui/feedback.tsx";

function ActiveGate({ children }: { children: ReactNode }) {
	const { state } = useSession();
	return state.status === "active" ? children : null;
}

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { "Content-Type": "application/json" },
	});
}

const planDefaults = {
	state: "planned",
	policyVersion: "test-policy",
	needsApproval: true,
	quorum: 1,
	approvals: [],
	connector: "test",
} satisfies Partial<Plan>;

const plan1: Plan = {
	...planDefaults,
	id: "plan-1",
	traceId: "trace-1",
	tool: "kubectl.apply",
	owner: "alice",
	impact: "dev",
	created: "2026-12-08T01:00:00Z",
	expires: "2099-12-08T02:00:00Z",
};

const plan2: Plan = {
	...planDefaults,
	id: "plan-2",
	traceId: "trace-2",
	tool: "sql.exec",
	owner: "bob",
	impact: "prod",
	created: "2026-12-08T01:01:00Z",
	expires: "2099-12-08T02:00:00Z",
};

describe("Approvals", () => {
	beforeEach(() => {
		clearCache();
	});

	afterEach(() => {
		cleanup();
		vi.restoreAllMocks();
		vi.unstubAllGlobals();
		history.replaceState(null, "", window.location.pathname);
		clearCache();
	});

	it.each([1, 200])(
		"keeps the dedicated pending count (%i) when the approvals list loads",
		async (count) => {
			const recent = Array.from({ length: 200 }, (_, i) => ({
				...plan2,
				id: `recent-${i}`,
				state: "approved",
			}));
			vi.stubGlobal(
				"EventSource",
				class {
					addEventListener() {}
					close() {}
				},
			);
			vi.stubGlobal(
				"fetch",
				vi.fn(async (url: string) => {
					if (url === "/ui/auth/me") {
						return jsonResponse({
							username: "reviewer",
							subject: "reviewer",
							source: "local",
							stage: "active",
							systemRoles: ["approver"],
						});
					}
					if (url === "/approvals?limit=200")
						return jsonResponse({ plans: recent });
					if (url === "/approvals?state=planned&limit=200") {
						return jsonResponse({
							plans: Array.from({ length: count }, (_, i) => ({
								...plan1,
								id: `pending-${i}`,
							})),
						});
					}
					if (url === "/grants")
						return jsonResponse({
							grants: [{ state: "pending", expires: plan1.expires }],
						});
					return jsonResponse({}, 404);
				}),
			);

			render(
				<QueryClientProvider client={createQueryClient()}>
					<HashRouter>
						<SessionProvider>
							<FeedbackProvider>
								<App />
							</FeedbackProvider>
						</SessionProvider>
					</HashRouter>
				</QueryClientProvider>,
			);

			fireEvent.click(await screen.findByRole("tab", { name: /已批准/ }));
			await screen.findAllByRole("button", { name: /sql\.exec/ });
			const planCount = count === 200 ? "200+" : "1";
			const total = count === 200 ? "201+" : "2";
			expect(
				(
					await screen.findByLabelText(
						`${planCount} 个计划待审批，1 个提权申请待批准`,
					)
				).textContent,
			).toBe(total);
			expect(
				screen.getByLabelText(`${planCount} 个计划待审批`).textContent,
			).toBe(planCount);
		},
	);

	it("ignores stale detail response when clicking plans rapidly and avoids duplicate GET after approve", async () => {
		let resolvePlan1!: (r: Response) => void;
		let resolvePlan2!: (r: Response) => void;
		let plan2Approved = false;

		const fetchMock = vi
			.fn()
			.mockImplementation((url: string, init?: RequestInit) => {
				if (url === "/ui/auth/me") {
					return Promise.resolve(
						jsonResponse({
							username: "reviewer",
							subject: "reviewer",
							source: "local",
							stage: "active",
							systemRoles: ["approver"],
						}),
					);
				}
				if (url === "/approvals?limit=200") {
					return Promise.resolve(
						jsonResponse({
							plans: [
								plan1,
								plan2Approved ? { ...plan2, state: "approved" } : plan2,
							],
						}),
					);
				}
				if (url === "/approvals/plan-1") {
					return new Promise<Response>((resolve) => {
						resolvePlan1 = resolve;
					});
				}
				if (url === "/approvals/plan-2" && init?.method === "POST") {
					plan2Approved = true;
					return Promise.resolve(jsonResponse({ ...plan2, state: "approved" }));
				}
				if (
					url === "/approvals/plan-2" &&
					(!init?.method || init.method === "GET")
				) {
					if (plan2Approved) {
						return Promise.resolve(
							jsonResponse({ ...plan2, state: "approved" }),
						);
					}
					return new Promise<Response>((resolve) => {
						resolvePlan2 = resolve;
					});
				}
				if (url === "/approvals/plan-2/reject" && init?.method === "POST") {
					return Promise.resolve(jsonResponse({ ...plan2, state: "rejected" }));
				}
				return Promise.resolve(jsonResponse({}, 404));
			});
		vi.stubGlobal("fetch", fetchMock);

		const client = createQueryClient();
		const view = (search: string) => (
			<QueryClientProvider client={client}>
				<SessionProvider>
					<ActiveGate>
						<FeedbackProvider>
							<Approvals search={search} />
						</FeedbackProvider>
					</ActiveGate>
				</SessionProvider>
			</QueryClientProvider>
		);
		const { rerender } = render(view(""));

		const row1 = await screen.findByRole("button", { name: /kubectl\.apply/ });
		const row2 = await screen.findByRole("button", { name: /sql\.exec/ });

		// Click plan-1, then immediately click plan-2 before plan-1 resolves.
		fireEvent.click(row1);
		fireEvent.click(row2);

		resolvePlan2(jsonResponse({ ...plan2, dryRun: "FRESH-PLAN-2" }));
		await waitFor(() => {
			expect(screen.getByText("FRESH-PLAN-2")).toBeTruthy();
		});

		// Now stale plan-1 resolves; drawer must still show plan-2.
		resolvePlan1(jsonResponse({ ...plan1, dryRun: "STALE-PLAN-1" }));
		await waitFor(() => {
			expect(screen.queryByText("STALE-PLAN-1")).toBeNull();
			expect(screen.getByText("FRESH-PLAN-2")).toBeTruthy();
		});

		// An unrelated approvals render must leave the open drawer and its input focused.
		const reason = screen.getByPlaceholderText("审批理由（可选，记入审计）");
		reason.focus();
		const drawerChanges = new MutationObserver(() => undefined);
		drawerChanges.observe(document.body, {
			attributes: true,
			attributeFilter: ["class"],
		});
		rerender(view("sql"));
		expect(drawerChanges.takeRecords()).toHaveLength(0);
		drawerChanges.disconnect();
		expect(document.activeElement).toBe(reason);

		// Approve plan-2 via OTP + button and verify GET /approvals/plan-2 is called only once after approval (via onChanged, not twice).
		const otpInputs = screen.getAllByLabelText(/第 \d 位/);
		fireEvent.change(otpInputs[0], { target: { value: "123456" } });
		const approveBtn = screen.getByRole("button", { name: "同意" });
		fireEvent.click(approveBtn);

		await waitFor(() => {
			expect(plan2Approved).toBe(true);
		});

		const getPlan2Calls = fetchMock.mock.calls.filter(
			([url, init]) =>
				url === "/approvals/plan-2" && (!init?.method || init.method === "GET"),
		);
		// 1 initial open + 1 refresh from onChanged (no duplicate third GET).
		expect(getPlan2Calls).toHaveLength(2);
	});
});
