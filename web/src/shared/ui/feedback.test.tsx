import {
	cleanup,
	fireEvent,
	render,
	screen,
	waitFor,
	within,
} from "@testing-library/react";
import { afterEach, expect, test } from "vitest";
import { ApiError } from "@/shared/api/client.ts";
import { FeedbackProvider, useFeedback } from "@/shared/ui/feedback.tsx";
import { Modal } from "@/shared/ui/ui.tsx";

afterEach(cleanup);

test("invalid fields use the console notice and focus the first field", () => {
	render(
		<FeedbackProvider>
			<form>
				<label>
					用户名
					<input required />
				</label>
				<label>
					令牌名称
					<input required />
				</label>
			</form>
		</FeedbackProvider>,
	);
	const first = screen.getByRole("textbox", { name: "用户名" });
	expect(fireEvent.invalid(first)).toBe(false);
	expect(
		fireEvent.invalid(screen.getByRole("textbox", { name: "令牌名称" })),
	).toBe(false);
	expect(screen.getByRole("alert").textContent).toContain("请填写「用户名」");
	expect(document.activeElement).toBe(first);
});

test("validation feedback stays inside the native dialog", () => {
	render(
		<FeedbackProvider>
			<Modal open title="创建令牌" onClose={() => {}}>
				<form>
					<label>
						名称
						<input required />
					</label>
				</form>
			</Modal>
		</FeedbackProvider>,
	);
	const dialog = screen.getByRole("dialog");
	fireEvent.invalid(within(dialog).getByRole("textbox", { name: "名称" }));
	expect(within(dialog).getByRole("alert").textContent).toContain(
		"请填写「名称」",
	);
});

function IAMSignTrigger({ onSeen }: { onSeen: (sig?: string) => void }) {
	const { withIAMSign } = useFeedback();
	return (
		<button
			type="button"
			onClick={() =>
				void withIAMSign(async (sig) => {
					onSeen(sig);
					if (!sig) {
						throw new ApiError(
							"signature required",
							428,
							"iam_signature_required",
							{
								changeId: "chg_abc",
								command: "airlock iam sign --id chg_abc",
								summary: "create user alice",
								expiresAt: "2026-12-16T06:00:00Z",
							},
						);
					}
					return "ok";
				})
			}
		>
			执行
		</button>
	);
}

test("withIAMSign opens signature dialog on 428 and retries with signature", async () => {
	const seen: Array<string | undefined> = [];
	render(
		<FeedbackProvider>
			<IAMSignTrigger onSeen={(sig) => seen.push(sig)} />
		</FeedbackProvider>,
	);
	fireEvent.click(screen.getByRole("button", { name: "执行" }));
	const dialog = await screen.findByRole("dialog");
	expect(
		within(dialog).getByText("airlock iam sign --id chg_abc"),
	).toBeTruthy();
	fireEvent.change(
		within(dialog).getByRole("textbox", { name: "粘贴服务器输出的签名令牌" }),
		{
			target: { value: "chg_abc.sig123" },
		},
	);
	fireEvent.click(within(dialog).getByRole("button", { name: "提交签名" }));
	await waitFor(() => expect(seen).toEqual([undefined, "chg_abc.sig123"]));
});
