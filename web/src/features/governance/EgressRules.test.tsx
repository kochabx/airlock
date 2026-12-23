import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
	act,
	cleanup,
	fireEvent,
	render,
	screen,
	within,
} from "@testing-library/react";
import { useState } from "react";
import { afterEach, expect, it, vi } from "vitest";
import { EgressRules } from "@/features/governance/EgressRules.tsx";
import {
	type EgressConfig,
	getEgressRules,
} from "@/features/governance/governance.ts";

vi.mock("@/features/governance/governance.ts", () => ({
	getEgressRules: vi.fn(),
}));
afterEach(cleanup);

it("shows the source and configured status returned by the runtime", async () => {
	vi.mocked(getEgressRules).mockResolvedValue({
		appliedVersion: 0,
		syncState: "synced",
		rules: [
			{
				id: "aws_access_key",
				source: "builtin",
				infoType: "CREDENTIAL_SECRET",
				enabled: false,
			},
			{
				id: "corp.token",
				source: "custom",
				infoType: "CREDENTIAL_TOKEN",
				enabled: true,
				pattern: "CORP-[0-9]{4}",
				confidence: 0.95,
			},
		],
	});
	const client = new QueryClient();
	render(
		<QueryClientProvider client={client}>
			<EgressRules
				config={{}}
				draftText={null}
				setDraftText={vi.fn()}
				saveEgress={vi.fn()}
				readOnly={false}
				busy={false}
			/>
		</QueryClientProvider>,
	);
	const builtin = await screen.findByRole("row", { name: /aws_access_key/ });
	expect(within(builtin).getByText("内置")).toBeTruthy();
	expect(within(builtin).getByText("已禁用")).toBeTruthy();
	const custom = screen.getByRole("row", { name: /corp.token/ });
	expect(within(custom).getByText("自定义")).toBeTruthy();
	expect(within(custom).getByText("已启用")).toBeTruthy();
	fireEvent.click(within(custom).getByRole("button", { name: "corp.token" }));
	const details = within(
		screen.getByRole("dialog", { name: "规则详情 · corp.token" }),
	);
	expect(details.getByText("CORP-[0-9]{4}")).toBeTruthy();
	expect(details.getByText("规则置信度 95%")).toBeTruthy();
	fireEvent.click(details.getByRole("button", { name: "关闭" }));
	expect(screen.queryByRole("dialog")).toBeNull();
});

function Editor({
	initial,
	onSave,
}: {
	initial: EgressConfig;
	onSave: (draft: EgressConfig) => void;
}) {
	const [config, setConfig] = useState(initial);
	const [version, setVersion] = useState(0);
	const [draftText, setDraftText] = useState<string | null>(null);
	return (
		<EgressRules
			config={config}
			version={version}
			draftText={draftText}
			setDraftText={setDraftText}
			saveEgress={(draft) => {
				onSave(draft);
				setConfig(draft);
				setVersion(1);
				setDraftText(null);
			}}
			readOnly={false}
			busy={false}
		/>
	);
}

it("stages both sources and waits for the runtime to report the saved states", async () => {
	const builtin = {
		id: "aws_access_key",
		source: "builtin",
		infoType: "CREDENTIAL_SECRET",
		enabled: false,
	} as const;
	const custom = {
		id: "corp.token",
		source: "custom",
		infoType: "CREDENTIAL_TOKEN",
		enabled: true,
	} as const;
	vi.mocked(getEgressRules).mockResolvedValue({
		appliedVersion: 0,
		syncState: "synced",
		rules: [builtin, custom],
	});
	const saved = vi.fn();
	const initial: EgressConfig = {
		disabledRules: ["aws_access_key", "another.rule"],
		customRules: [
			{
				id: "corp.token",
				infoType: "CREDENTIAL_TOKEN",
				pattern: "CORP-[0-9]{4}",
				confidence: 0.95,
			},
		],
	};
	const client = new QueryClient();
	render(
		<QueryClientProvider client={client}>
			<Editor initial={initial} onSave={saved} />
		</QueryClientProvider>,
	);
	fireEvent.click(
		await screen.findByRole("button", { name: "启用 aws_access_key" }),
	);
	fireEvent.click(screen.getByRole("button", { name: "禁用 corp.token" }));
	expect(screen.getByText("待保存启用")).toBeTruthy();
	expect(screen.getByText("待保存禁用")).toBeTruthy();
	expect(saved).not.toHaveBeenCalled();

	fireEvent.click(screen.getByRole("button", { name: "保存脱敏配置" }));
	expect(saved).toHaveBeenCalledWith({
		...initial,
		disabledRules: ["another.rule", "corp.token"],
	});
	const builtinRow = screen.getByRole("row", { name: /aws_access_key/ });
	const customRow = screen.getByRole("row", { name: /corp.token/ });
	expect(within(builtinRow).getByText("已禁用")).toBeTruthy();
	expect(within(customRow).getByText("已启用")).toBeTruthy();
	expect(screen.getAllByText("已保存，待生效")).toHaveLength(2);

	vi.mocked(getEgressRules).mockResolvedValue({
		appliedVersion: 0,
		syncState: "failed",
		syncError: "配置校验失败",
		rules: [builtin, custom],
	});
	act(() => {
		void client.invalidateQueries({
			queryKey: ["governance", "egress", "rules"],
		});
	});
	expect((await screen.findByRole("alert")).textContent).toContain(
		"热加载失败：配置校验失败",
	);
	expect(within(builtinRow).getByText("已禁用")).toBeTruthy();

	vi.mocked(getEgressRules).mockResolvedValue({
		appliedVersion: 1,
		syncState: "synced",
		rules: [
			{ ...builtin, enabled: true },
			{ ...custom, enabled: false },
		],
	});
	act(() => {
		void client.invalidateQueries({
			queryKey: ["governance", "egress", "rules"],
		});
	});
	expect(await within(builtinRow).findByText("已启用")).toBeTruthy();
	expect(within(customRow).getByText("已禁用")).toBeTruthy();
	expect(screen.queryByText("已保存，待生效")).toBeNull();
});

it("allows saving directly after switching a rule action in the details modal", async () => {
	vi.mocked(getEgressRules).mockResolvedValue({
		appliedVersion: 0,
		syncState: "synced",
		rules: [
			{
				id: "aws_access_key",
				source: "builtin",
				infoType: "CREDENTIAL_SECRET",
				enabled: true,
			},
		],
	});
	const saved = vi.fn();
	const client = new QueryClient();
	render(
		<QueryClientProvider client={client}>
			<Editor initial={{ defaultProfile: "standard" }} onSave={saved} />
		</QueryClientProvider>,
	);
	fireEvent.click(
		await screen.findByRole("button", { name: "aws_access_key" }),
	);
	const details = within(
		screen.getByRole("dialog", { name: "规则详情 · aws_access_key" }),
	);
	const modalSave = details.getByRole<HTMLButtonElement>("button", {
		name: "保存",
	});
	expect(modalSave.disabled).toBe(true);
	fireEvent.click(details.getByRole("button", { name: "命中动作" }));
	fireEvent.click(
		within(details.getByRole("listbox", { name: "命中动作" })).getByRole(
			"option",
			{ name: "仅审计" },
		),
	);
	expect(modalSave.disabled).toBe(false);
	fireEvent.click(modalSave);
	expect(screen.queryByRole("dialog")).toBeNull();
	expect(saved).toHaveBeenCalledWith({
		defaultProfile: "standard",
		profiles: {
			standard: {
				minConfidence: 0.75,
				actions: { aws_access_key: { kind: "audit" } },
			},
		},
	});
});
