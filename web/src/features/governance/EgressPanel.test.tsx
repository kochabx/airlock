import {
	cleanup,
	fireEvent,
	render,
	screen,
	within,
} from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { EgressPanel } from "@/features/governance/EgressPanel.tsx";
import { FeedbackProvider } from "@/shared/ui/feedback.tsx";

afterEach(cleanup);

it("previews the JSON draft and highlights UTF-8 byte spans", () => {
	const runPreview = vi.fn();
	const draft = {
		defaultProfile: "shadow",
		profiles: { shadow: { minConfidence: 0.75, actions: {} } },
		allowlist: { keys: ["example"] },
	};
	const input = "中文 CORP-1234";
	render(
		<EgressPanel
			egress={{}}
			draftText={JSON.stringify(draft)}
			setDraftText={vi.fn()}
			runPreview={runPreview}
			saveEgress={vi.fn()}
			readOnly={false}
			busy={false}
			preview={{
				input,
				result: {
					changed: true,
					scrubbed: "中文 [redacted:token]",
					report: {
						redactions: 1,
						audited: 0,
						withheld: false,
						findings: [
							{
								start: 7,
								end: 16,
								ruleId: "corp.token",
								infoType: "CREDENTIAL_TOKEN",
								confidence: 0.95,
								action: "redact",
							},
						],
					},
				},
			}}
		/>,
		{ wrapper: FeedbackProvider },
	);
	fireEvent.click(screen.getByRole("button", { name: "预览 Profile" }));
	fireEvent.click(
		within(screen.getByRole("listbox", { name: "预览 Profile" })).getByRole(
			"option",
			{ name: "shadow" },
		),
	);
	const previewButton = screen.getByRole("button", { name: "预览草稿" });
	const inputEditor = screen.getByRole("textbox", { name: "测试输入文本" });
	const output = screen.getByText("中文 [redacted:token]");
	expect(inputEditor.compareDocumentPosition(previewButton)).toBe(
		Node.DOCUMENT_POSITION_FOLLOWING,
	);
	expect(previewButton.compareDocumentPosition(output)).toBe(
		Node.DOCUMENT_POSITION_FOLLOWING,
	);
	fireEvent.click(previewButton);
	expect(runPreview).toHaveBeenCalledWith({
		text: "password=example-password",
		draft,
		profile: "shadow",
	});
	expect(screen.getByTitle("corp.token · redact").textContent).toBe(
		"CORP-1234",
	);
	const exampleButton = screen.getByRole("button", {
		name: "Profile 动作与白名单示例",
	});
	fireEvent.click(exampleButton);
	const example = screen.getByRole("dialog", {
		name: "Profile 动作与白名单示例",
	});
	expect(within(example).getByRole("button", { name: "复制" })).toBeTruthy();
	fireEvent.keyDown(exampleButton, { key: "Escape" });
	expect(screen.queryByRole("dialog")).toBeNull();
});

it("adds a rule and merges its action into the default Profile draft", () => {
	const setDraftText = vi.fn();
	const saveEgress = vi.fn();
	const draft = {
		defaultProfile: "strict",
		profiles: {
			strict: {
				minConfidence: 0.6,
				actions: { PII_EMAIL: { kind: "audit" } },
			},
		},
	};
	render(
		<EgressPanel
			egress={{}}
			draftText={JSON.stringify(draft)}
			setDraftText={setDraftText}
			runPreview={vi.fn()}
			saveEgress={saveEgress}
			readOnly={false}
			busy={false}
			preview={null}
		/>,
		{ wrapper: FeedbackProvider },
	);
	fireEvent.click(screen.getByRole("button", { name: "新增规则" }));
	const dialog = within(screen.getByRole("dialog", { name: "新增规则" }));
	const pattern = String.raw`\bCORP-[0-9]+\b`;
	fireEvent.change(dialog.getByLabelText("规则名"), {
		target: { value: "corp.token" },
	});
	fireEvent.change(dialog.getByLabelText("正则（Go RE2）"), {
		target: { value: pattern },
	});
	fireEvent.click(
		dialog.getByRole("button", { name: "命中后的动作（默认 Profile）" }),
	);
	fireEvent.click(
		within(
			dialog.getByRole("listbox", { name: "命中后的动作（默认 Profile）" }),
		).getByRole("option", { name: "哈希" }),
	);
	fireEvent.click(dialog.getByRole("button", { name: "添加到草稿" }));
	expect(JSON.parse(setDraftText.mock.calls[0][0])).toEqual({
		...draft,
		customRules: [
			{ id: "corp.token", infoType: "CUSTOM", pattern, confidence: 1 },
		],
		profiles: {
			strict: {
				minConfidence: 0.6,
				actions: {
					...draft.profiles.strict.actions,
					"corp.token": { kind: "hash" },
				},
			},
		},
	});
	expect(saveEgress).not.toHaveBeenCalled();
});
