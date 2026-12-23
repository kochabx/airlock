import { usePreferences } from "@/shared/lib/preferences.tsx";
import { Icon, icons } from "@/shared/ui/Icon.tsx";
import { UserMenu } from "@/shared/ui/UserMenu.tsx";

export function Topbar({
	subject,
	kbdLabel,
	onOpenPalette,
}: {
	subject: string;
	kbdLabel: string;
	onOpenPalette: () => void;
}) {
	const { theme, toggleTheme } = usePreferences();

	return (
		<header className="floating-topbar">
			<div className="topbar-right">
				<button
					type="button"
					className="sidebar-toggle-btn"
					aria-label="切换外观主题"
					title={
						theme === "porcelain"
							? "切换暮色钛金（深色）"
							: "切换浅瓷晨光（浅色）"
					}
					onClick={toggleTheme}
				>
					<svg
						width="14"
						height="14"
						viewBox="0 0 24 24"
						fill="none"
						stroke="currentColor"
						strokeWidth="1.8"
						strokeLinecap="round"
						strokeLinejoin="round"
						aria-hidden="true"
					>
						{theme === "porcelain" ? (
							<path d={icons.moon} />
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
					className="search-pill"
					aria-label="快速检索"
					onClick={onOpenPalette}
				>
					<Icon d={icons.search} />
					<span className="search-text">快速检索</span>
					<span className="kbd-chip">{kbdLabel}</span>
				</button>
				<UserMenu subject={subject} />
			</div>
		</header>
	);
}
