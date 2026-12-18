import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { FeedbackProvider } from "../../components/feedback.tsx";
import { EgressPanel } from "./EgressPanel.tsx";

afterEach(cleanup);

it("previews the JSON draft and highlights UTF-8 byte spans", () => {
	const runPreview = vi.fn();
	const draft = { defaultProfile: "shadow", allowlist: { keys: ["example"] } };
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
	fireEvent.change(screen.getByRole("textbox", { name: "Profile" }), {
		target: { value: "shadow" },
	});
	fireEvent.click(screen.getByRole("button", { name: "预览草稿" }));
	expect(runPreview).toHaveBeenCalledWith({
		text: "password=example-password",
		draft,
		profile: "shadow",
	});
	expect(screen.getByTitle("corp.token · redact").textContent).toBe(
		"CORP-1234",
	);
});
