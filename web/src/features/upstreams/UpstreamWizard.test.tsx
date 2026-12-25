import { cleanup, fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { UpstreamWizard } from "@/features/upstreams/UpstreamWizard.tsx";
import { clearCache } from "@/shared/api/client.ts";
import { renderWithProviders } from "@/shared/test/render.tsx";

describe("UpstreamWizard", () => {
	afterEach(() => {
		cleanup();
		vi.unstubAllGlobals();
		clearCache();
	});

	it("validates required fields and switches between basic and auth tabs", () => {
		renderWithProviders(
			<UpstreamWizard
				open
				caps={{
					enabled: true,
					containerEnabled: false,
					isolatedNetwork: false,
					encryptionEnabled: true,
					maxUpstreams: 20,
				}}
				onClose={vi.fn()}
				onSaved={vi.fn()}
			/>,
		);

		expect(screen.getByRole("dialog", { name: "安装动态上游" })).toBeTruthy();
		fireEvent.click(screen.getByRole("button", { name: "安装" }));
		expect(screen.getByRole("alert")).toBeTruthy();

		fireEvent.click(screen.getByRole("tab", { name: "鉴权凭据" }));
		expect(screen.getByRole("button", { name: "添加变量" })).toBeTruthy();
	});

	it("submits a new HTTP upstream through the TanStack Query mutation with TOTP", async () => {
		const fetchMock = vi.fn(async (path: string, options?: RequestInit) => {
			if (path === "/admin/upstreams" && options?.method === "POST") {
				return Response.json({
					name: "grafana",
					enabled: true,
					version: 1,
					upstream: {
						transport: "http",
						endpoint: "https://mcp.example.com/mcp",
					},
				});
			}
			return Response.json({});
		});
		vi.stubGlobal("fetch", fetchMock);

		const onSaved = vi.fn();
		const onClose = vi.fn();
		renderWithProviders(
			<UpstreamWizard
				open
				initialDraft={{ transport: "http" }}
				caps={{
					enabled: true,
					containerEnabled: false,
					isolatedNetwork: false,
					encryptionEnabled: true,
					maxUpstreams: 20,
				}}
				onClose={onClose}
				onSaved={onSaved}
			/>,
		);

		fireEvent.change(screen.getByLabelText(/上游名称/), {
			target: { value: "grafana" },
		});
		fireEvent.change(screen.getByLabelText(/Endpoint URL/), {
			target: { value: "https://mcp.example.com/mcp" },
		});
		fireEvent.click(screen.getByRole("button", { name: "安装" }));

		const totpInput = await screen.findByLabelText("第 1 位");
		fireEvent.change(totpInput, { target: { value: "123456" } });

		await waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1));
		expect(onClose).toHaveBeenCalledTimes(1);
		expect(
			fetchMock.mock.calls.some(
				([path, opts]) =>
					path === "/admin/upstreams" && opts?.method === "POST",
			),
		).toBe(true);
	});
});
