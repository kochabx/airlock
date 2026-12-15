import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, test } from "vitest";
import { FeedbackProvider } from "./feedback.tsx";
import { Modal } from "./ui.tsx";

afterEach(cleanup);

test("invalid fields use the console notice and focus the first field", () => {
	render(
		<FeedbackProvider>
			<form>
				<label>用户名<input required /></label>
				<label>令牌名称<input required /></label>
			</form>
		</FeedbackProvider>,
	);
	const first = screen.getByRole("textbox", { name: "用户名" });
	expect(fireEvent.invalid(first)).toBe(false);
	expect(fireEvent.invalid(screen.getByRole("textbox", { name: "令牌名称" }))).toBe(false);
	expect(screen.getByRole("alert").textContent).toContain("请填写「用户名」");
	expect(document.activeElement).toBe(first);
});

test("validation feedback stays inside the native dialog", () => {
	render(
		<FeedbackProvider>
			<Modal open title="创建令牌" onClose={() => {}}>
				<form><label>名称<input required /></label></form>
			</Modal>
		</FeedbackProvider>,
	);
	const dialog = screen.getByRole("dialog");
	fireEvent.invalid(within(dialog).getByRole("textbox", { name: "名称" }));
	expect(within(dialog).getByRole("alert").textContent).toContain("请填写「名称」");
});
