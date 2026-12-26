import { cleanup, fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { RoleEditor } from "@/features/roles/RoleEditorModal.tsx";
import { computeToolCandidatesByRow } from "@/features/roles/roleDraft.ts";
import { clearCache } from "@/shared/api/client.ts";
import type { ToolView } from "@/shared/lib/types.ts";
import { renderWithProviders } from "@/shared/test/render.tsx";

const tool = (over: Partial<ToolView>): ToolView => ({
	name: "k8s.pods_list",
	upstream: "k8s",
	downstream: "pods_list",
	access: "read",
	protocol: "http",
	description: "List pods",
	scope: "upstream",
	approval: false,
	roles: [],
	available: true,
	...over,
});

describe("computeToolCandidatesByRow", () => {
	it("only includes active exposed tools as candidates and counts non-active tools as unexposed", () => {
		const res = computeToolCandidatesByRow(
			[
				{
					id: 0,
					kind: "tool",
					access: ["read"],
					upstreams: "",
					match: "*",
					exclude: "",
				},
			],
			[
				tool({ name: "k8s.pods_list", state: "active", access: "read" }),
				tool({
					name: "mysql.list_tables",
					upstream: "mysql",
					downstream: "list_tables",
					state: "discovered",
					access: "read",
					available: false,
				}),
				tool({
					name: "strata.list_files",
					upstream: "strata",
					downstream: "list_files",
					state: "disabled",
					access: "read",
					available: false,
				}),
				tool({
					name: "mongo.find",
					upstream: "mongo",
					downstream: "find",
					state: "drifted",
					access: "read",
					available: false,
				}),
				tool({
					name: "k8s.secret_get",
					downstream: "secret_get",
					state: "rejected",
					access: "read",
					available: false,
				}),
				tool({
					name: "k8s.unreviewed",
					downstream: "unreviewed",
					state: "discovered",
					access: "",
					available: false,
				}),
			],
		);

		expect(res.get(0)).toEqual({
			candidates: ["k8s.pods_list"],
			unexposedCount: 5,
		});
	});
});

describe("RoleEditorModal", () => {
	afterEach(() => {
		cleanup();
		vi.unstubAllGlobals();
		clearCache();
	});

	it("supports adding/removing permission rows, previewing matches, and creating a role", async () => {
		const fetchMock = vi.fn(async (path: string, options?: RequestInit) => {
			if (path === "/admin/roles/preview") {
				return Response.json({
					counts: {
						tools: 1,
						resources: 0,
						prompts: 0,
						llmRoutes: 0,
						a2aAgents: 0,
					},
					matched: {
						tools: [{ name: "k8s.pods_list", upstream: "k8s", access: "read" }],
						resources: [],
						prompts: [],
						llmRoutes: [],
						a2aAgents: [],
					},
				});
			}
			if (path === "/admin/roles" && options?.method === "POST") {
				return Response.json({ name: "ops-read", version: 1 });
			}
			return Response.json({});
		});
		vi.stubGlobal("fetch", fetchMock);

		const saved = vi.fn(async () => {});
		renderWithProviders(
			// biome-ignore lint/a11y/useValidAriaRole: role is a domain prop on RoleEditor, not an ARIA role
			<RoleEditor
				role={null}
				readOnly={false}
				upstreams={["k8s"]}
				tools={[
					{
						name: "k8s.pods_list",
						upstream: "k8s",
						downstream: "pods_list",
						access: "read",
						protocol: "http",
						description: "List pods",
						scope: "upstream",
						approval: false,
						roles: [],
						available: true,
					},
				]}
				close={vi.fn()}
				saved={saved}
			/>,
		);

		fireEvent.change(screen.getByLabelText("名称"), {
			target: { value: "ops-read" },
		});
		fireEvent.click(screen.getByRole("button", { name: "添加授权条目" }));
		expect(screen.getByText("授权条目 #1")).toBeTruthy();

		fireEvent.change(screen.getByLabelText("匹配模式"), {
			target: { value: "k8s.*" },
		});

		await waitFor(() => expect(screen.getByText("k8s.pods_list")).toBeTruthy());

		fireEvent.click(screen.getByRole("button", { name: "保存" }));
		const totpInput = await screen.findByLabelText("第 1 位");
		fireEvent.change(totpInput, { target: { value: "123456" } });

		await waitFor(() => expect(saved).toHaveBeenCalledTimes(1));
		expect(
			fetchMock.mock.calls.some(
				([path, opts]) => path === "/admin/roles" && opts?.method === "POST",
			),
		).toBe(true);
	});

	it("uses change signature only (without TOTP) on bound role update", async () => {
		const putCalls: Array<{ totp: string | null; sig: string | null }> = [];
		const fetchMock = vi.fn(async (path: string, options?: RequestInit) => {
			if (path === "/admin/roles/preview") {
				return Response.json({
					counts: {
						tools: 1,
						resources: 0,
						prompts: 0,
						llmRoutes: 0,
						a2aAgents: 0,
					},
					matched: {
						tools: [{ name: "k8s.pods_list", upstream: "k8s", access: "read" }],
						resources: [],
						prompts: [],
						llmRoutes: [],
						a2aAgents: [],
					},
				});
			}
			if (path === "/admin/roles/read" && options?.method === "PUT") {
				const headers = new Headers(options.headers);
				const totp = headers.get("X-Airlock-TOTP");
				const sig = headers.get("X-Airlock-Signature");
				putCalls.push({ totp, sig });
				if (!sig) {
					return Response.json(
						{
							error: "signature_required",
							domain: "iam",
							changeId: "chg_123",
							command: "airlock sign --id chg_123",
							summary: "update role read (1 bound accounts)",
							expiresAt: "2026-12-26T16:00:00Z",
						},
						{ status: 428 },
					);
				}
				return Response.json({ name: "read", version: 2 });
			}
			return Response.json({});
		});
		vi.stubGlobal("fetch", fetchMock);

		const saved = vi.fn(async () => {});
		renderWithProviders(
			<RoleEditor
				role={{
					name: "read",
					description: "Read only",
					enabled: true,
					source: "db",
					permissions: [{ kind: "tool", access: ["read"], match: ["*"] }],
					version: 1,
					boundAccounts: 1,
					matched: {
						tools: [],
						resources: [],
						prompts: [],
						llmRoutes: [],
						a2aAgents: [],
					},
					counts: {
						tools: 0,
						resources: 0,
						prompts: 0,
						llmRoutes: 0,
						a2aAgents: 0,
					},
				}}
				readOnly={false}
				upstreams={["k8s"]}
				tools={[tool({ state: "active" })]}
				close={vi.fn()}
				saved={saved}
			/>,
		);

		fireEvent.click(screen.getByRole("button", { name: "保存" }));

		// SignDialog opens directly without any TOTP prompt.
		const sigInput = await screen.findByPlaceholderText("chg_... . ...");
		expect(screen.queryByLabelText("第 1 位")).toBeNull();
		fireEvent.change(sigInput, { target: { value: "chg_123.sig_abc" } });
		fireEvent.click(screen.getByRole("button", { name: "提交签名" }));

		await waitFor(() => expect(saved).toHaveBeenCalledTimes(1));
		expect(putCalls).toEqual([
			{ totp: null, sig: null },
			{ totp: null, sig: "chg_123.sig_abc" },
		]);
	});
});
