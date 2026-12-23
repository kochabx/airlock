import { QueryClientProvider } from "@tanstack/react-query";
import {
	cleanup,
	fireEvent,
	render,
	screen,
	waitFor,
} from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { Roles } from "@/features/roles/Roles.tsx";
import { clearCache } from "@/shared/api/client.ts";
import { createQueryClient } from "@/shared/query/client.ts";
import { FeedbackProvider } from "@/shared/ui/feedback.tsx";

const emptyGroups = {
	resources: [],
	prompts: [],
	llmRoutes: [],
	a2aAgents: [],
};
const emptyCounts = { resources: 0, prompts: 0, llmRoutes: 0, a2aAgents: 0 };
const preview = {
	matched: {
		...emptyGroups,
		tools: [{ name: "ops.pods_get", upstream: "ops", access: "read" }],
	},
	counts: { ...emptyCounts, tools: 1 },
};

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	clearCache();
});

it("previews a scoped permission in the role editor", async () => {
	const fetchMock = vi.fn().mockImplementation((url: string) => {
		switch (url) {
			case "/admin/roles":
				return Promise.resolve(Response.json({ roles: [] }));
			case "/admin/snapshot":
				return Promise.resolve(Response.json({ upstreams: [{ name: "ops" }] }));
			case "/admin/roles/preview":
				return Promise.resolve(Response.json(preview));
			default:
				throw new Error(url);
		}
	});
	vi.stubGlobal("fetch", fetchMock);
	render(
		<QueryClientProvider client={createQueryClient()}>
			<FeedbackProvider>
				<Roles readOnly={false} />
			</FeedbackProvider>
		</QueryClientProvider>,
	);
	fireEvent.click(await screen.findByRole("button", { name: "新建角色" }));
	fireEvent.click(screen.getByRole("button", { name: "添加授权条目" }));
	fireEvent.click(await screen.findByRole("checkbox", { name: "ops" }));
	fireEvent.change(screen.getByLabelText("匹配模式"), {
		target: { value: "pods_*" },
	});
	fireEvent.change(screen.getByLabelText("排除模式"), {
		target: { value: "*secret*" },
	});
	await waitFor(() =>
		expect(fetchMock).toHaveBeenCalledWith(
			"/admin/roles/preview",
			expect.objectContaining({
				method: "POST",
				body: JSON.stringify({
					permissions: [
						{
							kind: "tool",
							match: ["pods_*"],
							exclude: ["*secret*"],
							upstreams: ["ops"],
						},
					],
				}),
			}),
		),
	);
	expect(await screen.findByText("ops.pods_get")).toBeTruthy();
});

it("shows role details without mutation actions to auditors", async () => {
	const role = {
		...preview,
		name: "ops-reader",
		source: "db",
		enabled: true,
		boundAccounts: 2,
		permissions: [{ kind: "tool", match: ["pods_*"] }],
	};
	vi.stubGlobal(
		"fetch",
		vi.fn().mockResolvedValue(Response.json({ roles: [role] })),
	);
	render(
		<QueryClientProvider client={createQueryClient()}>
			<FeedbackProvider>
				<Roles readOnly />
			</FeedbackProvider>
		</QueryClientProvider>,
	);
	expect(await screen.findByText("ops-reader")).toBeTruthy();
	expect(screen.queryByRole("button", { name: "新建角色" })).toBeNull();
	expect(screen.queryByRole("button", { name: "删除" })).toBeNull();
	fireEvent.click(screen.getByRole("button", { name: "查看" }));
	expect(await screen.findByText("ops.pods_get")).toBeTruthy();
	expect(screen.queryByRole("button", { name: "保存" })).toBeNull();
});

it("applies the read-only all-tools role example with one click", async () => {
	const fetchMock = vi.fn().mockImplementation((url: string) => {
		switch (url) {
			case "/admin/roles":
				return Promise.resolve(Response.json({ roles: [] }));
			case "/admin/snapshot":
				return Promise.resolve(Response.json({ upstreams: [{ name: "ops" }] }));
			case "/admin/roles/preview":
				return Promise.resolve(Response.json(preview));
			default:
				throw new Error(url);
		}
	});
	vi.stubGlobal("fetch", fetchMock);
	render(
		<QueryClientProvider client={createQueryClient()}>
			<FeedbackProvider>
				<Roles readOnly={false} />
			</FeedbackProvider>
		</QueryClientProvider>,
	);
	fireEvent.click(await screen.findByRole("button", { name: "新建角色" }));
	fireEvent.click(screen.getByRole("button", { name: "只读角色示例" }));
	fireEvent.click(screen.getByRole("button", { name: "填入示例" }));

	expect((screen.getByLabelText("名称") as HTMLInputElement).value).toBe(
		"read",
	);
	expect((screen.getByLabelText("匹配模式") as HTMLInputElement).value).toBe(
		"*",
	);
	expect(
		(screen.getByRole("checkbox", { name: "read" }) as HTMLInputElement)
			.checked,
	).toBe(true);
	await waitFor(() =>
		expect(fetchMock).toHaveBeenCalledWith(
			"/admin/roles/preview",
			expect.objectContaining({
				method: "POST",
				body: JSON.stringify({
					permissions: [
						{
							kind: "tool",
							access: ["read"],
							match: ["*"],
							exclude: [],
							upstreams: [],
						},
					],
				}),
			}),
		),
	);
});

it("switches permission kind via the custom Select and updates access options", async () => {
	const fetchMock = vi.fn().mockImplementation((url: string) => {
		switch (url) {
			case "/admin/roles":
				return Promise.resolve(Response.json({ roles: [] }));
			case "/admin/snapshot":
				return Promise.resolve(Response.json({ upstreams: [] }));
			case "/admin/roles/preview":
				return Promise.resolve(Response.json(preview));
			default:
				throw new Error(url);
		}
	});
	vi.stubGlobal("fetch", fetchMock);
	render(
		<QueryClientProvider client={createQueryClient()}>
			<FeedbackProvider>
				<Roles readOnly={false} />
			</FeedbackProvider>
		</QueryClientProvider>,
	);
	fireEvent.click(await screen.findByRole("button", { name: "新建角色" }));
	fireEvent.click(screen.getByRole("button", { name: "添加授权条目" }));

	expect(screen.getByRole("checkbox", { name: "destructive" })).toBeTruthy();
	fireEvent.click(screen.getByRole("button", { name: "类型" }));
	fireEvent.click(screen.getByRole("option", { name: "资源" }));

	expect(screen.queryByRole("checkbox", { name: "destructive" })).toBeNull();
	expect(screen.getByRole("checkbox", { name: "read" })).toBeTruthy();
});
