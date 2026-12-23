import { usePreferences } from "../lib/preferences.tsx";
import type { Tab } from "../lib/tabs.ts";

export function FloatingDock({
	canObserve,
	canAudit,
	onNavigate,
	onOpenPalette,
}: {
	canObserve: boolean;
	canAudit: boolean;
	onNavigate: (tab: Tab) => void;
	onOpenPalette: () => void;
}) {
	const {
		theme,
		toggleTheme,
		density,
		toggleDensity,
		liveTelemetry,
		toggleLiveTelemetry,
	} = usePreferences();

	return (
		<div className="floating-dock" role="toolbar" aria-label="快捷操作栏">
			{canObserve && (
				<button
					type="button"
					className={"dock-btn" + (liveTelemetry ? " active" : "")}
					data-tooltip={liveTelemetry ? "暂停实时遥测" : "恢复实时遥测"}
					aria-label={liveTelemetry ? "暂停实时遥测" : "恢复实时遥测"}
					aria-pressed={liveTelemetry}
					onClick={toggleLiveTelemetry}
				>
					<svg viewBox="0 0 24 24" aria-hidden="true">
						{liveTelemetry ? (
							<>
								<rect x="6" y="5" width="4" height="14" rx="1" />
								<rect x="14" y="5" width="4" height="14" rx="1" />
							</>
						) : (
							<path d="M8 5.5v13l10-6.5-10-6.5Z" />
						)}
					</svg>
				</button>
			)}

			<button
				type="button"
				className="dock-btn"
				data-tooltip="切换浅瓷 / 钛暗质感"
				aria-label={theme === "porcelain" ? "切换暮色钛金" : "切换浅瓷晨光"}
				onClick={toggleTheme}
			>
				<svg viewBox="0 0 24 24" aria-hidden="true">
					{theme === "porcelain" ? (
						<path d="M20 14.5A8.5 8.5 0 1 1 9.5 4a7 7 0 0 0 10.5 10.5Z" />
					) : (
						<>
							<circle cx="12" cy="12" r="4" />
							<path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41" />
						</>
					)}
				</svg>
			</button>

			<button
				type="button"
				className={"dock-btn" + (density === "compact" ? " active" : "")}
				data-tooltip="切换呼吸 / 紧凑密度"
				aria-label={density === "breathing" ? "切换紧凑密度" : "切换呼吸密度"}
				aria-pressed={density === "compact"}
				onClick={toggleDensity}
			>
				<svg viewBox="0 0 24 24" aria-hidden="true">
					<path d="M4 7h16M4 12h16M4 17h16" />
				</svg>
			</button>

			{canAudit && (
				<button
					type="button"
					className="dock-btn"
					data-tooltip="前往审计检索"
					aria-label="前往审计检索"
					onClick={() => onNavigate("audit")}
				>
					<svg viewBox="0 0 24 24" aria-hidden="true">
						<path d="M14 2H7a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V7l-5-5Z" />
						<path d="M14 2v5h5M9 13h6M9 17h4" />
					</svg>
				</button>
			)}

			<button
				type="button"
				className="dock-btn"
				data-tooltip="命令面板 (⌘K)"
				aria-label="打开命令面板"
				onClick={onOpenPalette}
			>
				<svg viewBox="0 0 24 24" aria-hidden="true">
					<path d="M18 3a3 3 0 0 0-3 3v12a3 3 0 0 0 3 3 3 3 0 0 0 3-3 3 3 0 0 0-3-3H6a3 3 0 0 0-3 3 3 3 0 0 0 3 3 3 3 0 0 0 3-3V6a3 3 0 0 0-3-3 3 3 0 0 0-3 3 3 3 0 0 0 3 3h12a3 3 0 0 0 3-3 3 3 0 0 0-3-3Z" />
				</svg>
			</button>
		</div>
	);
}
