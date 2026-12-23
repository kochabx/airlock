import { cleanup, fireEvent, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ToolSpecFields } from "@/features/registry/ToolSpecFields.tsx";
import { renderWithProviders } from "@/shared/test/render.tsx";

describe("ToolSpecFields", () => {
	afterEach(cleanup);

	it("renders access/scope fields and propagates updates", () => {
		const onChange = vi.fn();
		renderWithProviders(
			<ToolSpecFields
				spec={{
					name: "k8s.pods_get",
					upstream: "k8s",
					tool: "pods_get",
					access: "read",
				}}
				onChange={onChange}
			/>,
		);

		const scopeInput = screen.getByPlaceholderText(
			"namespace / database / cluster",
		);
		fireEvent.change(scopeInput, { target: { value: "namespace" } });
		expect(onChange).toHaveBeenCalledWith({
			scope: "namespace",
			scopeArg: undefined,
		});
	});
});
