import { QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { PreferencesProvider, usePreferences } from "../lib/preferences.tsx";
import { createQueryClient } from "../lib/query.ts";
import { CommandPalette } from "./CommandPalette.tsx";
import { FloatingDock } from "./FloatingDock.tsx";

function PreferencesProbe() {
	const { theme, toggleTheme, density, toggleDensity } = usePreferences();
	return (
		<div>
			<span data-testid="theme">{theme}</span>
			<span data-testid="density">{density}</span>
			<button type="button" onClick={toggleTheme}>
				toggle-theme
			</button>
			<button type="button" onClick={toggleDensity}>
				toggle-density
			</button>
		</div>
	);
}

describe("Preferences & CommandPalette", () => {
	beforeEach(() => {
		window.localStorage.clear();
		delete document.documentElement.dataset.theme;
		delete document.documentElement.dataset.density;
	});

	afterEach(() => {
		cleanup();
		vi.restoreAllMocks();
	});

	it("defaults to porcelain/breathing and persists theme and density toggles", () => {
		render(
			<PreferencesProvider>
				<PreferencesProbe />
			</PreferencesProvider>,
		);

		expect(screen.getByTestId("theme").textContent).toBe("porcelain");
		expect(screen.getByTestId("density").textContent).toBe("breathing");
		expect(document.documentElement.dataset.theme).toBe("porcelain");
		expect(document.documentElement.dataset.density).toBe("breathing");

		fireEvent.click(screen.getByRole("button", { name: "toggle-theme" }));
		expect(screen.getByTestId("theme").textContent).toBe("titanium");
		expect(document.documentElement.dataset.theme).toBe("titanium");
		expect(window.localStorage.getItem("airlock.theme")).toBe("titanium");

		fireEvent.click(screen.getByRole("button", { name: "toggle-density" }));
		expect(screen.getByTestId("density").textContent).toBe("compact");
		expect(document.documentElement.dataset.density).toBe("compact");
		expect(window.localStorage.getItem("airlock.density")).toBe("compact");
	});

	it("filters allowed navigation items and navigates on click", () => {
		const onNavigate = vi.fn();
		const onClose = vi.fn();

		render(
			<QueryClientProvider client={createQueryClient()}>
				<PreferencesProvider>
					<CommandPalette
						open
						onClose={onClose}
						allowed={(tab) => tab === "status" || tab === "audit"}
						onNavigate={onNavigate}
						onSelectPlan={vi.fn()}
					/>
				</PreferencesProvider>
			</QueryClientProvider>,
		);

		const input = screen.getByRole("searchbox", { name: "快速检索输入" });
		fireEvent.change(input, { target: { value: "审计" } });

		expect(screen.queryByText("运行观测")).toBeNull();
		const auditBtn = screen.getByRole("button", { name: /审计检索/ });
		fireEvent.click(auditBtn);

		expect(onNavigate).toHaveBeenCalledWith("audit");
		expect(onClose).toHaveBeenCalled();
	});

	it("toggles theme and density from FloatingDock", () => {
		const onOpenPalette = vi.fn();
		render(
			<PreferencesProvider>
				<FloatingDock
					canObserve
					canAudit
					onNavigate={vi.fn()}
					onOpenPalette={onOpenPalette}
				/>
			</PreferencesProvider>,
		);

		fireEvent.click(screen.getByRole("button", { name: "切换暮色钛金" }));
		expect(document.documentElement.dataset.theme).toBe("titanium");

		fireEvent.click(screen.getByRole("button", { name: "切换紧凑密度" }));
		expect(document.documentElement.dataset.density).toBe("compact");

		fireEvent.click(screen.getByRole("button", { name: "打开命令面板" }));
		expect(onOpenPalette).toHaveBeenCalled();
	});
});
