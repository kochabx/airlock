import {
	type ReactNode,
	useCallback,
	useLayoutEffect,
	useRef,
	useState,
} from "react";
import type { Tab } from "@/shared/lib/tabs.ts";
import { icons } from "@/shared/ui/Icon.tsx";

const navGroups: {
	label: string;
	items: { tab: Tab; label: string; icon: ReactNode }[];
}[] = [
	{
		label: "观测",
		items: [
			{
				tab: "status",
				label: "运行观测",
				icon: <path d={icons.activity} />,
			},
		],
	},
	{
		label: "审批",
		items: [
			{
				tab: "approvals",
				label: "审批中心",
				icon: (
					<>
						<circle cx="12" cy="12" r="9" />
						<path d="m8.5 12 2.5 2.5 4.5-5" />
					</>
				),
			},
		],
	},
	{
		label: "审计",
		items: [
			{
				tab: "audit",
				label: "审计检索",
				icon: (
					<>
						<circle cx="11" cy="11" r="7" />
						<path d="m20 20-4-4" />
					</>
				),
			},
		],
	},
	{
		label: "管理",
		items: [
			{
				tab: "config",
				label: "上游配置",
				icon: (
					<>
						<rect x="3" y="4" width="18" height="6" rx="2" />
						<rect x="3" y="14" width="18" height="6" rx="2" />
						<path d="M7 7h.01M7 17h.01" />
					</>
				),
			},
			{
				tab: "governance",
				label: "运行治理",
				icon: (
					<>
						<path d="M12 3l7.5 3.6v5.7c0 4.5-3.2 8.2-7.5 9.4-4.3-1.2-7.5-4.9-7.5-9.4V6.6L12 3z" />
						<path d="m9 12 2 2 4-4" />
					</>
				),
			},
			{
				tab: "registry",
				label: "工具目录",
				icon: (
					<>
						<rect x="3" y="4" width="7" height="7" rx="1.5" />
						<rect x="14" y="4" width="7" height="7" rx="1.5" />
						<rect x="3" y="13" width="7" height="7" rx="1.5" />
						<rect x="14" y="13" width="7" height="7" rx="1.5" />
					</>
				),
			},
			{
				tab: "roles",
				label: "角色管理",
				icon: (
					<>
						<path d="M12 3l7 3v5c0 4.5-3 8.5-7 10-4-1.5-7-5.5-7-10V6l7-3z" />
						<circle cx="12" cy="11" r="2.2" />
					</>
				),
			},
			{
				tab: "users",
				label: "账户管理",
				icon: (
					<>
						<circle cx="9" cy="8.5" r="3" />
						<path d="M3.5 19.5a5.5 5.5 0 0 1 11 0" />
						<circle cx="16.5" cy="9.5" r="2.2" />
						<path d="M15.5 15.5a4.5 4.5 0 0 1 5 4" />
					</>
				),
			},
		],
	},
];

export function Sidebar({
	navTab,
	collapsed,
	onToggleCollapsed,
	allowed,
	onPrefetch,
	onSelect,
	plans,
	plansAtLimit,
	grants,
	exportsCount,
}: {
	navTab: Tab;
	collapsed: boolean;
	onToggleCollapsed: () => void;
	allowed: (t: Tab) => boolean;
	onPrefetch: (t: Tab) => void;
	onSelect: (t: Tab) => void;
	plans: number;
	plansAtLimit: boolean;
	grants: number;
	exportsCount: number;
}) {
	const navRef = useRef<HTMLElement>(null);
	const navMountedRef = useRef(false);
	const [navIndicator, setNavIndicator] = useState<{
		left: number;
		top: number;
		width: number;
		height: number;
	} | null>(null);
	const [navAnimate, setNavAnimate] = useState(false);

	const measureNav = useCallback(() => {
		const nav = navRef.current;
		if (!nav) return;
		const active = nav.querySelector<HTMLButtonElement>("button.active");
		if (!active || active.offsetWidth === 0 || active.offsetHeight === 0) {
			setNavIndicator(null);
			return;
		}
		setNavIndicator({
			left: active.offsetLeft,
			top: active.offsetTop,
			width: active.offsetWidth,
			height: active.offsetHeight,
		});
	}, []);

	useLayoutEffect(() => {
		void navTab;
		void collapsed;
		measureNav();
		if (navMountedRef.current) {
			setNavAnimate(true);
		} else {
			navMountedRef.current = true;
		}
	}, [navTab, collapsed, measureNav]);

	useLayoutEffect(() => {
		const nav = navRef.current;
		if (!nav || typeof ResizeObserver === "undefined") return;
		const ro = new ResizeObserver(measureNav);
		ro.observe(nav);
		return () => ro.disconnect();
	}, [measureNav]);

	const approvalsHint = [
		plans > 0 && `${plans}${plansAtLimit ? "+" : ""} 个计划待审批`,
		grants > 0 && `${grants} 个提权申请待批准`,
	]
		.filter(Boolean)
		.join("，");

	return (
		<aside className={"sidebar-island" + (collapsed ? " collapsed" : "")}>
			<div className="sidebar-header">
				<div className="brand-name">
					<span className="brand-mark" aria-hidden="true">
						<svg
							width="16"
							height="16"
							viewBox="0 0 24 24"
							fill="none"
							stroke="currentColor"
							strokeWidth="2"
							strokeLinecap="round"
							strokeLinejoin="round"
							aria-hidden="true"
						>
							<path d="M12 3l7.5 3.6v5.7c0 4.5-3.2 8.2-7.5 9.4-4.3-1.2-7.5-4.9-7.5-9.4V6.6L12 3z" />
							<circle cx="12" cy="11.5" r="2.2" />
							<path d="M12 13.7v2.6" />
						</svg>
					</span>
					<span className="brand-text">Airlock</span>
				</div>
				<button
					type="button"
					className="theme-btn"
					aria-label={collapsed ? "展开导航栏" : "收起导航栏"}
					aria-expanded={!collapsed}
					title={collapsed ? "展开导航栏" : "收起导航栏"}
					onClick={onToggleCollapsed}
				>
					<svg
						width="15"
						height="15"
						viewBox="0 0 24 24"
						fill="none"
						stroke="currentColor"
						strokeWidth="2"
						strokeLinecap="round"
						aria-hidden="true"
					>
						<path d={icons.menu} />
					</svg>
				</button>
			</div>
			<nav
				ref={navRef}
				aria-label="控制台"
				className={[
					"nav-list",
					navIndicator ? "has-indicator" : "",
					navAnimate ? "nav-animate" : "",
				]
					.filter(Boolean)
					.join(" ")}
			>
				{navIndicator && (
					<div
						className="nav-glider"
						aria-hidden="true"
						style={{
							height: navIndicator.height,
							transform: `translateY(${navIndicator.top}px)`,
						}}
					/>
				)}
				{navGroups.map((group) => {
					const items = group.items.filter((i) => allowed(i.tab));
					if (!items.length) return null;
					return (
						<div key={group.label} className="nav-group">
							{items.map((item) => (
								<button
									key={item.tab}
									type="button"
									className={
										"nav-item" + (item.tab === navTab ? " active" : "")
									}
									aria-current={item.tab === navTab ? "page" : undefined}
									title={collapsed ? item.label : undefined}
									onMouseEnter={() => onPrefetch(item.tab)}
									onFocus={() => onPrefetch(item.tab)}
									onClick={() => onSelect(item.tab)}
								>
									<svg viewBox="0 0 24 24" aria-hidden="true">
										{item.icon}
									</svg>
									<span className="nav-item-text">{item.label}</span>
									{item.tab === "approvals" && approvalsHint && (
										<span
											className="nav-badge pending tabular"
											role="status"
											aria-label={approvalsHint}
										>
											{plans + grants}
											{plansAtLimit ? "+" : ""}
										</span>
									)}
									{item.tab === "registry" && exportsCount > 0 && (
										<span
											className="nav-badge pending tabular"
											role="status"
											aria-label={`${exportsCount} 个工具版本待审核`}
										>
											{exportsCount}
										</span>
									)}
								</button>
							))}
						</div>
					);
				})}
			</nav>
		</aside>
	);
}
