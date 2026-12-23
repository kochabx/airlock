import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { useState } from "react";
import { afterEach, describe, expect, it } from "vitest";
import { Drawer } from "@/shared/ui/Drawer.tsx";
import { Modal } from "@/shared/ui/ui.tsx";

function DrawerHarness() {
	const [open, setOpen] = useState(false);
	return (
		<div>
			<button type="button" onClick={() => setOpen(true)}>
				打开抽屉
			</button>
			{open && (
				<Drawer label="测试抽屉" onClose={() => setOpen(false)}>
					<button type="button" onClick={() => setOpen(false)}>
						抽屉内关闭
					</button>
				</Drawer>
			)}
		</div>
	);
}

function ModalHarness() {
	const [open, setOpen] = useState(false);
	return (
		<div>
			<button type="button" onClick={() => setOpen(true)}>
				打开弹窗
			</button>
			<Modal open={open} title="测试弹窗" onClose={() => setOpen(false)}>
				<p>内容</p>
			</Modal>
		</div>
	);
}

describe("Shared UI in-place accessibility", () => {
	afterEach(cleanup);

	it("Drawer exposes dialog semantics, closes on Escape, and restores opener focus", () => {
		render(<DrawerHarness />);
		const trigger = screen.getByRole("button", { name: "打开抽屉" });
		trigger.focus();
		fireEvent.click(trigger);

		const drawer = screen.getByRole("dialog", { name: "测试抽屉" });
		expect(drawer.getAttribute("aria-modal")).toBe("true");
		expect(document.activeElement).toBe(drawer);

		fireEvent.keyDown(document, { key: "Escape" });
		expect(screen.queryByRole("dialog", { name: "测试抽屉" })).toBeNull();
		expect(document.activeElement).toBe(trigger);
	});

	it("Modal exposes aria-modal and restores focus when closed", () => {
		render(<ModalHarness />);
		const trigger = screen.getByRole("button", { name: "打开弹窗" });
		trigger.focus();
		fireEvent.click(trigger);

		const dialog = screen.getByRole("dialog", { name: "测试弹窗" });
		expect(dialog.getAttribute("aria-modal")).toBe("true");

		fireEvent.click(screen.getByRole("button", { name: "关闭" }));
		expect(screen.queryByRole("dialog", { name: "测试弹窗" })).toBeNull();
		expect(document.activeElement).toBe(trigger);
	});
});
