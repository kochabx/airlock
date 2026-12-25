import { cleanup, fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { RoleEditor } from "@/features/roles/RoleEditorModal.tsx";
import { clearCache } from "@/shared/api/client.ts";
import { renderWithProviders } from "@/shared/test/render.tsx";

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
});
