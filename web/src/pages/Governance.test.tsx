import { QueryClientProvider } from "@tanstack/react-query";
import {
	cleanup,
	fireEvent,
	render,
	screen,
	waitFor,
} from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { FeedbackProvider } from "../components/feedback.tsx";
import { clearCache } from "../lib/api.ts";
import { createQueryClient } from "../lib/query.ts";
import { Governance } from "./Governance.tsx";

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	clearCache();
});

function openGovernance(readOnly = false) {
	const fetchMock = vi.fn(async (path: string, options?: RequestInit) => {
		if (options?.method === "PUT")
			return Response.json(JSON.parse(String(options.body)));
		const section = path.split("/").at(-1);
		const data =
			section === "limits"
				? { perPrincipal: 4 }
				: section === "notify"
					? []
					: section === "policies"
						? { policies: [] }
						: section === "routes"
							? { items: [{ name: "primary", spec: {} }] }
							: {};
		return Response.json(data);
	});
	vi.stubGlobal("fetch", fetchMock);
	render(
		<QueryClientProvider client={createQueryClient()}>
			<FeedbackProvider>
				<Governance readOnly={readOnly} />
			</FeedbackProvider>
		</QueryClientProvider>,
	);
	return fetchMock;
}

it("keeps the limits draft when loading extension records and prompts for TOTP before saving", async () => {
	const fetchMock = openGovernance();
	fireEvent.click(screen.getByText("限流防护", { exact: true }));
	const input = screen.getByLabelText(
		"单主体速率（次/秒）",
	) as HTMLInputElement;
	await waitFor(() => expect(input.value).toBe("4"));
	fireEvent.change(input, { target: { value: "17" } });

	fireEvent.click(screen.getByText("扩展路由", { exact: true }));
	await screen.findByText("primary");
	fireEvent.click(screen.getByText("限流防护", { exact: true }));
	expect(
		(screen.getByLabelText("单主体速率（次/秒）") as HTMLInputElement).value,
	).toBe("17");

	fireEvent.click(screen.getByRole("button", { name: "保存" }));
	expect(
		await screen.findByRole("heading", { name: "保存限流配置" }),
	).toBeTruthy();
	expect(
		fetchMock.mock.calls.filter(
			([path]) => path === "/admin/governance/limits",
		),
	).toHaveLength(1);
	fireEvent.change(screen.getByLabelText("第 1 位"), {
		target: { value: "123456" },
	});
	await waitFor(() => {
		const put = fetchMock.mock.calls.find(
			([path, options]) =>
				path === "/admin/governance/limits" && options?.method === "PUT",
		);
		expect(new Headers(put?.[1]?.headers).get("X-Airlock-TOTP")).toBe("123456");
		expect(JSON.parse(String(put?.[1]?.body))).toMatchObject({
			perPrincipal: 17,
		});
	});
});

it("disables the limits write action for an auditor", async () => {
	openGovernance(true);
	fireEvent.click(screen.getByText("限流防护", { exact: true }));
	await waitFor(() =>
		expect(
			(screen.getByLabelText("单主体速率（次/秒）") as HTMLInputElement).value,
		).toBe("4"),
	);
	expect(
		(screen.getByRole("button", { name: "保存" }) as HTMLButtonElement)
			.disabled,
	).toBe(true);
});
