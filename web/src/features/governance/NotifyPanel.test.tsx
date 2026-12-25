import { cleanup, fireEvent, screen } from "@testing-library/react";
import { useState } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { KeyedNotifyDTO } from "@/features/governance/NotifyPanel.tsx";
import { NotifyPanel } from "@/features/governance/NotifyPanel.tsx";
import { renderWithProviders } from "@/shared/test/render.tsx";

function NotifyHarness({
	onSave,
	onTest,
}: {
	onSave: () => void;
	onTest: () => void;
}) {
	const [targets, setTargets] = useState<KeyedNotifyDTO[]>([]);
	const [msg, setMsg] = useState("测试通知内容");
	let seq = 1;
	return (
		<NotifyPanel
			notifyTargets={targets}
			setNotifyTargets={setTargets}
			nextKey={() => `n-${seq++}`}
			notifyMsg={msg}
			setNotifyMsg={setMsg}
			saveNotify={onSave}
			sendNotifyTest={onTest}
			readOnly={false}
			busy={false}
			saving={false}
		/>
	);
}

describe("NotifyPanel", () => {
	afterEach(cleanup);

	it("adds a channel, switches credential mode, saves and sends a test notification", () => {
		const onSave = vi.fn();
		const onTest = vi.fn();
		renderWithProviders(<NotifyHarness onSave={onSave} onTest={onTest} />);

		fireEvent.click(screen.getByRole("button", { name: "添加渠道" }));
		expect(screen.getByPlaceholderText("输入 Webhook URL")).toBeTruthy();

		fireEvent.click(screen.getByText("加密存储"));
		fireEvent.click(screen.getByText("外部引用"));
		expect(screen.getByLabelText("Webhook URL 环境变量名")).toBeTruthy();

		fireEvent.click(screen.getByRole("button", { name: "保存" }));
		expect(onSave).toHaveBeenCalledTimes(1);

		fireEvent.click(screen.getByRole("button", { name: "发送测试通知" }));
		expect(onTest).toHaveBeenCalledTimes(1);
	});
});
