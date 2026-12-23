import { QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { CommandPalette } from "@/app/CommandPalette.tsx";
import {
	PreferencesProvider,
	usePreferences,
} from "@/shared/lib/preferences.tsx";
import { createQueryClient } from "@/shared/query/client.ts";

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
		window.sessionStorage.clear();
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
		expect(window.sessionStorage.getItem("airlock.theme")).toBe("titanium");

		fireEvent.click(screen.getByRole("button", { name: "toggle-density" }));
		expect(screen.getByTestId("density").textContent).toBe("compact");
		expect(document.documentElement.dataset.density).toBe("compact");
		expect(window.sessionStorage.getItem("airlock.density")).toBe("compact");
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
});
