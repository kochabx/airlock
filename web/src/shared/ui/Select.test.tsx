import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { Select } from "@/shared/ui/Select.tsx";
import { Modal } from "@/shared/ui/ui.tsx";

const options = [
	{ value: "", label: "添加工具…" },
	{ value: "list_schemas", label: "list_schemas" },
];

afterEach(cleanup);

test("modal selects keep their listbox inside the dialog and accept a choice", () => {
	const onChange = vi.fn();
	render(
		<Modal open title="编辑上游" onClose={vi.fn()}>
			<Select value="" options={options} onChange={onChange} label="添加工具" />
		</Modal>,
	);
	fireEvent.click(screen.getByRole("button", { name: "添加工具" }));
	const menu = screen.getByRole("listbox", { name: "添加工具" });
	expect(menu.parentElement).toBe(
		screen.getByRole("dialog", { name: "编辑上游" }),
	);
	fireEvent.click(screen.getByRole("option", { name: "list_schemas" }));
	expect(onChange).toHaveBeenCalledWith("list_schemas");
	expect(screen.queryByRole("listbox")).toBeNull();
});

test("selects outside a dialog keep the body portal", () => {
	render(
		<Select value="" options={options} onChange={vi.fn()} label="添加工具" />,
	);
	fireEvent.click(screen.getByRole("button", { name: "添加工具" }));
	expect(screen.getByRole("listbox").parentElement).toBe(document.body);
});
