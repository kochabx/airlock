import { QueryClientProvider } from "@tanstack/react-query";
import {
	cleanup,
	fireEvent,
	render,
	screen,
	waitFor,
	within,
} from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { Governance } from "@/features/governance/Governance.tsx";
import { clearCache } from "@/shared/api/client.ts";
import { createQueryClient } from "@/shared/query/client.ts";
import { FeedbackProvider } from "@/shared/ui/feedback.tsx";

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	clearCache();
});

function openGovernance(readOnly = false) {
	const fetchMock = vi.fn(async (path: string, options?: RequestInit) => {
		if (options?.method === "PUT")
			return Response.json(JSON.parse(String(options.body)));
		if (path === "/admin/governance/egress")
			return Response.json({ config: {}, version: 0 });
		if (path === "/admin/governance/egress/rules")
			return Response.json({
				appliedVersion: 0,
				syncState: "synced",
				builtinProfiles: {
					standard: { minConfidence: 0.75, actions: {} },
					strict: {
						minConfidence: 0.55,
						actions: { PII_EMAIL: { kind: "pseudonymize" } },
					},
				},
				rules: [
					{
						id: "email",
						infoType: "PII_EMAIL",
						source: "builtin",
						enabled: true,
						confidence: 0.96,
						pattern: "\\S+@\\S+",
					},
				],
			});
		if (path === "/admin/governance/egress/preview")
			return Response.json({
				scrubbed: "[redacted:secret]",
				changed: true,
				report: { redactions: 1, audited: 0, withheld: false },
			});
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
	const input = (await screen.findByLabelText(
		"单主体速率（次/秒）",
	)) as HTMLInputElement;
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

it("updates Profile and rule action drafts, allows saving directly, and clears stale previews", async () => {
	const fetchMock = openGovernance();
	const email = await screen.findByRole("button", { name: "email" });
	const row = screen.getByRole("row", { name: /email/ });
	expect(within(row).getByText("无动作")).toBeTruthy();
	const defaultProfile = screen.getByRole<HTMLButtonElement>("button", {
		name: "默认 Profile",
	});
	await waitFor(() => expect(defaultProfile.disabled).toBe(false));
	fireEvent.click(defaultProfile);
	fireEvent.click(
		within(screen.getByRole("listbox", { name: "默认 Profile" })).getByRole(
			"option",
			{ name: "strict" },
		),
	);
	expect(within(row).getByText("假名化")).toBeTruthy();

	fireEvent.click(email);
	const details = within(screen.getByRole("dialog", { name: /规则详情/ }));
	fireEvent.click(details.getByRole("button", { name: "命中动作" }));
	fireEvent.click(
		within(details.getByRole("listbox", { name: "命中动作" })).getByRole(
			"option",
			{ name: "脱敏替换" },
		),
	);
	fireEvent.click(details.getByRole("button", { name: "完成" }));
	expect(within(row).getByText("脱敏替换")).toBeTruthy();
	const save = screen.getByRole<HTMLButtonElement>("button", { name: "保存" });
	expect(save.disabled).toBe(false);
	fireEvent.click(screen.getByRole("button", { name: "预览草稿" }));
	await screen.findByText("[redacted:secret]");
	expect(save.disabled).toBe(false);
	const preview = fetchMock.mock.calls.find(
		([path]) => path === "/admin/governance/egress/preview",
	);
	expect(JSON.parse(String(preview?.[1]?.body)).draft).toMatchObject({
		defaultProfile: "strict",
		profiles: {
			strict: { minConfidence: 0.55, actions: { email: { kind: "redact" } } },
		},
	});
	fireEvent.click(defaultProfile);
	fireEvent.click(
		within(screen.getByRole("listbox", { name: "默认 Profile" })).getByRole(
			"option",
			{ name: "standard" },
		),
	);
	expect(save.disabled).toBe(false);
	expect(screen.queryByText("[redacted:secret]")).toBeNull();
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

it("echoes wecom notify type and default events when events are omitted", async () => {
	vi.stubGlobal(
		"fetch",
		vi.fn(async (input: RequestInfo | URL) => {
			const path = String(input);
			if (path === "/admin/governance/notify") {
				return Response.json([
					{
						type: "wecom",
						urlEnv: "WECOM_WEBHOOK_URL",
						events: [],
					},
				]);
			}
			if (path === "/admin/governance/egress/rules") {
				return Response.json({
					rules: [],
					builtinProfiles: {},
					appliedVersion: 1,
					syncState: "synced",
				});
			}
			if (path === "/admin/governance/egress") {
				return Response.json({ config: {}, version: 1 });
			}
			return Response.json({});
		}),
	);
	render(
		<QueryClientProvider client={createQueryClient()}>
			<FeedbackProvider>
				<Governance />
			</FeedbackProvider>
		</QueryClientProvider>,
	);
	fireEvent.click(screen.getByText("审批通知", { exact: true }));
	await waitFor(() => {
		expect(
			screen.getByRole("button", { name: "渠道类型" }).textContent,
		).toContain("企业微信 (WeCom)");
	});
	expect(screen.getByRole("button", { name: "待审批" }).className).toContain(
		"chip-on",
	);
	expect(screen.getByRole("button", { name: "破窗" }).className).toContain(
		"chip-on",
	);
});
