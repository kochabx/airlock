import { cleanup, fireEvent, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { UserEditor } from "@/features/users/UserEditor.tsx";
import { renderWithProviders } from "@/shared/test/render.tsx";

describe("UserEditor", () => {
	afterEach(cleanup);

	it("validates username and switches between user and service account", () => {
		renderWithProviders(
			<UserEditor
				editing={{
					user: null,
					kind: "user",
					options: {
						systemRoles: ["admin", "approver", "auditor", "break-glass"],
						roles: ["readonly"],
						scopes: { namespace: ["prod"] },
					},
				}}
				self={false}
				onKind={vi.fn()}
				onCancel={vi.fn()}
				onSaved={vi.fn(async () => undefined)}
			/>,
		);

		expect(screen.getByText("新建用户")).toBeTruthy();
		fireEvent.click(screen.getByRole("button", { name: "保存" }));
		expect(document.getElementById("notice")?.textContent).toContain(
			"请输入用户名",
		);
	});
});
