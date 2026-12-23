import { cleanup, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { PlanDrawer } from "@/features/approvals/PlanDrawer.tsx";
import { useMe, useSession } from "@/shared/lib/session.tsx";
import { renderWithProviders } from "@/shared/test/render.tsx";

vi.mock("@/shared/lib/session.tsx", () => ({
	useMe: vi.fn(),
	useSession: vi.fn(),
}));

describe("PlanDrawer", () => {
	afterEach(() => {
		cleanup();
		vi.restoreAllMocks();
	});

	it("renders plan timeline, dry run, and approval controls for approver", () => {
		vi.mocked(useMe).mockReturnValue({
			username: "alice",
			stage: "active",
			source: "local",
			subject: "alice",
			systemRoles: ["approver"],
		});
		vi.mocked(useSession).mockReturnValue({
			state: {
				status: "active",
				me: {
					username: "alice",
					stage: "active",
					source: "local",
					subject: "alice",
					systemRoles: ["approver"],
				},
			},
			refresh: vi.fn(),
			hasRole: (...roles) => roles.includes("approver"),
		});

		renderWithProviders(
			<PlanDrawer
				plan={{
					id: "plan-1",
					traceId: "tr-1",
					policyVersion: "v1",
					tool: "k8s.apply",
					connector: "k8s",
					owner: "agent-1",
					state: "planned",
					needsApproval: true,
					quorum: 1,
					created: "2026-12-23T06:00:00Z",
					expires: "2026-12-23T07:00:00Z",
					approvals: [],
					args: { namespace: "prod" },
					dryRun: "deployment/api configured",
				}}
				onClose={vi.fn()}
				onChanged={vi.fn(async () => undefined)}
			/>,
		);

		expect(screen.getByText("k8s.apply")).toBeTruthy();
		expect(screen.getByText("deployment/api configured")).toBeTruthy();
		expect(screen.getByRole("button", { name: "同意" })).toBeTruthy();
		expect(screen.getByRole("button", { name: "拒绝" })).toBeTruthy();
	});
});
