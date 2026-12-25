import { cleanup, fireEvent, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ResourcesPromptsTab } from "@/features/tools/ResourcesPromptsTab.tsx";
import { renderWithProviders } from "@/shared/test/render.tsx";

describe("ResourcesPromptsTab", () => {
	afterEach(() => {
		cleanup();
		vi.restoreAllMocks();
	});

	it("renders resources and prompts lists and opens creation modal", async () => {
		vi.stubGlobal(
			"fetch",
			vi.fn().mockImplementation((url: string) => {
				if (url.includes("/resources")) {
					return Promise.resolve(
						new Response(
							JSON.stringify({
								resources: [
									{
										name: "runbooks",
										upstream: "docs",
										version: 1,
										enabled: true,
										spec: {
											name: "runbooks",
											upstream: "docs",
											uriTemplate: "file:///docs/{name}.md",
											description: "运维手册",
											allow: ["file:///docs/*"],
										},
									},
								],
							}),
							{ status: 200, headers: { "Content-Type": "application/json" } },
						),
					);
				}
				return Promise.resolve(
					new Response(
						JSON.stringify({ records: [], upstreams: [], tools: [] }),
						{
							status: 200,
							headers: { "Content-Type": "application/json" },
						},
					),
				);
			}),
		);

		renderWithProviders(<ResourcesPromptsTab />);
		expect(await screen.findByText("暴露资源 (Resources)")).toBeTruthy();

		fireEvent.click(screen.getByRole("button", { name: "新增资源" }));
		expect(screen.getByRole("dialog", { name: "新增资源" })).toBeTruthy();
	});
});
