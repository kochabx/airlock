import { cleanup, fireEvent, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { UpstreamWizard } from "@/features/upstreams/UpstreamWizard.tsx";
import { renderWithProviders } from "@/shared/test/render.tsx";

describe("UpstreamWizard", () => {
	afterEach(cleanup);

	it("validates required fields and switches between basic and auth tabs", () => {
		renderWithProviders(
			<UpstreamWizard
				open
				caps={{
					enabled: true,
					containerEnabled: false,
					isolatedNetwork: false,
					encryptionEnabled: true,
					maxUpstreams: 20,
				}}
				onClose={vi.fn()}
				onSaved={vi.fn()}
			/>,
		);

		expect(screen.getByRole("dialog", { name: "安装动态上游" })).toBeTruthy();
		fireEvent.click(screen.getByRole("button", { name: "安装" }));
		expect(screen.getByRole("alert")).toBeTruthy();

		fireEvent.click(screen.getByRole("tab", { name: "鉴权凭据" }));
		expect(screen.getByRole("button", { name: "添加变量" })).toBeTruthy();
	});
});
