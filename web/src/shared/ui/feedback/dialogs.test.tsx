import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { TOTPDialog } from "@/shared/ui/feedback/dialogs.tsx";

it("sends one request when a TOTP is entered twice before the dialog updates", async () => {
	const pasteCode = () =>
		fireEvent.paste(screen.getByLabelText("第 1 位"), {
			clipboardData: { getData: () => "123456" },
		});
	const submit = vi.fn(async () => "saved");
	submit.mockImplementationOnce(async () => {
		pasteCode();
		return "saved";
	});
	const resolve = vi.fn();
	render(
		<TOTPDialog
			state={{
				id: 1,
				title: "安装动态上游",
				description: "请输入管理员验证码",
				action: "安装",
				submit,
				resolve,
				reject: vi.fn(),
			}}
			onDone={vi.fn()}
		/>,
	);

	pasteCode();

	await waitFor(() => expect(resolve).toHaveBeenCalledWith("saved"));
	expect(submit).toHaveBeenCalledExactlyOnceWith("123456");
});
