import { cleanup, fireEvent, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { renderWithProviders } from "@/shared/test/render.tsx";
import { CodeEditor } from "@/shared/ui/CodeEditor.tsx";

describe("CodeEditor", () => {
	afterEach(cleanup);

	it("renders line numbers, syncs value changes, and shows error feedback", () => {
		const onChange = vi.fn();
		renderWithProviders(
			<CodeEditor
				language="json"
				ariaLabel="JSON 配置"
				value={'{\n  "a": 1\n}'}
				error="语法错误"
				onChange={onChange}
			/>,
		);

		const input = screen.getByRole("textbox", { name: "JSON 配置" });
		expect(screen.getAllByText("1").length).toBeGreaterThanOrEqual(1);
		expect(screen.getByText("3 行")).toBeTruthy();
		expect(screen.getByText("语法错误")).toBeTruthy();

		fireEvent.change(input, { target: { value: '{"a": 2}' } });
		expect(onChange).toHaveBeenCalledWith('{"a": 2}');
	});
});
