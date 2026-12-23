import {
	type ReactNode,
	Suspense,
	useCallback,
	useEffect,
	useLayoutEffect,
	useRef,
	useState,
} from "react";
import { Navigate, Route, Routes, useNavigate } from "react-router";
import { SignIn } from "./components/Auth.tsx";
import { CommandPalette } from "./components/CommandPalette.tsx";
import { ErrorBoundary } from "./components/ErrorBoundary.tsx";
import { ApprovalsSwitch, ToolsSwitch } from "./components/Switches.tsx";
import { UserMenu } from "./components/UserMenu.tsx";
import { Icon, icons } from "./components/ui.tsx";
import { API, prefetch } from "./lib/api.ts";
import {
	pendingPlanKey,
	planFromSearch,
	searchWithoutPlan,
} from "./lib/deeplink.ts";
import { PreferencesProvider, usePreferences } from "./lib/preferences.tsx";
import { queryKeys } from "./lib/query.ts";
import { useMe, useSession } from "./lib/session.tsx";
import { canOpen, type Tab, useHashTab, useTabNavigation } from "./lib/tabs.ts";
import { usePendingCounts } from "./lib/usePendingCounts.ts";
import {
	Account,
	Audit,
	Config,
	Governance,
	OAuthConsent,
	preloadTab,
	Roles,
	Status,
	Users,
} from "./pages/lazy.ts";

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
				icon: <path d="M3 12h4l3-8 4 16 3-8h4" />,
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
						<path d="M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12" />
						<circle cx="16" cy="6" r="2" />
						<circle cx="10" cy="12" r="2" />
						<circle cx="18" cy="18" r="2" />
					</>
				),
			},
			{
				tab: "registry",
				label: "工具目录",
				icon: (
					<>
						<path d="M12 3 4 6v6c0 4.5 3.4 8.3 8 9 4.6-.7 8-4.5 8-9V6l-8-3Z" />
						<path d="m9 12 2 2 4-4" />
					</>
				),
			},
			{
				tab: "roles",
				label: "角色管理",
				icon: (
					<path d="M12 3 4 6v6c0 4.5 3.4 8.3 8 9 4.6-.7 8-4.5 8-9V6l-8-3ZM9 12l2 2 4-4" />
				),
			},
			{
				tab: "users",
				label: "账户管理",
				icon: (
					<path d="M9 11.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7ZM2.5 20c1.2-3.4 3.7-5 6.5-5s5.3 1.6 6.5 5M16 4.5a3.5 3.5 0 0 1 0 7M18 15c1.8.6 3 2.2 3.5 5" />
				),
			},
		],
	},
];

const navPrefetch: Partial<Record<Tab, [readonly unknown[], string][]>> = {
	approvals: [[queryKeys.approvals, API.recentApprovals]],
	status: [[queryKeys.status, API.status]],
	registry: [[queryKeys.registry, API.registry]],
	roles: [[queryKeys.roles, API.roles]],
};

function prefetchTab(tab: Tab) {
	preloadTab(tab);
	for (const [key, path] of navPrefetch[tab] ?? []) prefetch(key, path);
}

export function App() {
	return (
		<PreferencesProvider>
			<AppRoot />
		</PreferencesProvider>
	);
}

function AppRoot() {
	const { state } = useSession();
	const navigate = useNavigate();
	const requestedTab = useHashTab();
	useEffect(() => {
		if (state.status === "loading" && requestedTab) preloadTab(requestedTab);
	}, [requestedTab, state.status]);
	// Capture ?plan=<id> before anything else and drop it from the address.
	useEffect(() => {
		const linked = planFromSearch(window.location.search);
		if (!linked) return;
		sessionStorage.setItem(pendingPlanKey, linked);
		history.replaceState(
			null,
			"",
			window.location.pathname + searchWithoutPlan(window.location.search),
		);
		void navigate("/approvals", { replace: true });
	}, [navigate]);
	// Nothing renders until the session is known: no flash of the console
	// for a signed-out visitor and no flash of sign-in for a signed-in one.
	if (state.status === "loading")
		return <div className="boot" aria-busy="true" />;
	if (state.status === "signed-out") return <SignIn pending={state.pending} />;
	// An MCP client's authorization request: consent after sign-in.
	return (
		<Suspense fallback={<div className="boot" aria-busy="true" />}>
			<Routes>
				<Route path="/oauth" element={<OAuthConsent />} />
				<Route path="*" element={<Console />} />
			</Routes>
		</Suspense>
	);
}

function Console() {
	const me = useMe();
	const { hasRole } = useSession();
	const go = useTabNavigation();
	const allowed = useCallback((t: Tab) => canOpen(t, hasRole), [hasRole]);
	const hashTab = useHashTab();
	const fallback: Tab = allowed("status")
		? "status"
		: allowed("approvals")
			? "approvals"
			: "registry";
	const tab: Tab = hashTab && allowed(hashTab) ? hashTab : fallback;
	useEffect(() => {
		prefetchTab(tab);
		viewStageRef.current?.scrollTo({ top: 0 });
	}, [tab]);

	const [search, setSearch] = useState("");
	const [paletteOpen, setPaletteOpen] = useState(false);
	const viewStageRef = useRef<HTMLDivElement>(null);
	const { theme, toggleTheme } = usePreferences();
	const counts = usePendingCounts(
		allowed("approvals"),
		allowed("exports"),
		allowed("grants"),
		allowed("status"),
	);
	const approvalsHint = [
		counts.plans > 0 &&
			`${counts.plans}${counts.plansAtLimit ? "+" : ""} 个计划待审批`,
		counts.grants > 0 && `${counts.grants} 个提权申请待批准`,
	]
		.filter(Boolean)
		.join("，");
	// landing sends a badged nav item to the list that holds the pending work.
	const landing = (t: Tab): Tab => {
		if (t === "registry" && counts.exports > 0 && allowed("exports"))
			return "exports";
		if (
			t === "approvals" &&
			counts.plans === 0 &&
			counts.grants > 0 &&
			allowed("grants")
		)
			return "grants";
		return t;
	};

	useEffect(() => {
		const onKey = (e: KeyboardEvent) => {
			if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
				e.preventDefault();
				setPaletteOpen((open) => !open);
			}
		};
		document.addEventListener("keydown", onKey);
		return () => document.removeEventListener("keydown", onKey);
	}, []);

	const navTab: Tab =
		tab === "grants" ? "approvals" : tab === "exports" ? "registry" : tab;
	const [sidebarCollapsed, setSidebarCollapsed] = useState(() => {
		try {
			return localStorage.getItem("airlock.sidebarCollapsed") === "1";
		} catch {
			return false;
		}
	});
	useEffect(() => {
		try {
			localStorage.setItem(
				"airlock.sidebarCollapsed",
				sidebarCollapsed ? "1" : "0",
			);
		} catch {
			// Ignore storage failures in restricted contexts.
		}
	}, [sidebarCollapsed]);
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
		void sidebarCollapsed;
		measureNav();
		if (navMountedRef.current) {
			setNavAnimate(true);
		} else {
			navMountedRef.current = true;
		}
	}, [navTab, sidebarCollapsed, measureNav]);

	useLayoutEffect(() => {
		const nav = navRef.current;
		if (!nav || typeof ResizeObserver === "undefined") return;
		const ro = new ResizeObserver(measureNav);
		ro.observe(nav);
		return () => ro.disconnect();
	}, [measureNav]);

	const totalPending = counts.plans + counts.grants;
	const kbdLabel =
		typeof navigator !== "undefined" &&
		/Mac|iPhone|iPad/.test(navigator.userAgent)
			? "⌘K"
			: "Ctrl K";

	return (
		<>
			<div className="mac-window">
				<div className="ambient-orb orb-1" aria-hidden="true" />
				<div className="ambient-orb orb-2" aria-hidden="true" />
				<aside
					className={"sidebar-island" + (sidebarCollapsed ? " collapsed" : "")}
				>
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
							aria-label={sidebarCollapsed ? "展开导航栏" : "收起导航栏"}
							aria-expanded={!sidebarCollapsed}
							title={sidebarCollapsed ? "展开导航栏" : "收起导航栏"}
							onClick={() => setSidebarCollapsed((c) => !c)}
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
								<path d="M4 7h16M4 12h16M4 17h16" />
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
											title={sidebarCollapsed ? item.label : undefined}
											onMouseEnter={() => prefetchTab(item.tab)}
											onFocus={() => prefetchTab(item.tab)}
											onClick={() => go(landing(item.tab))}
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
													{counts.plans + counts.grants}
													{counts.plansAtLimit ? "+" : ""}
												</span>
											)}
											{item.tab === "registry" && counts.exports > 0 && (
												<span
													className="nav-badge pending tabular"
													role="status"
													aria-label={`${counts.exports} 个工具版本待审核`}
												>
													{counts.exports}
												</span>
											)}
										</button>
									))}
								</div>
							);
						})}
					</nav>
				</aside>
				<main className="workspace">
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
										<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" />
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
								onClick={() => setPaletteOpen(true)}
							>
								<Icon d={icons.search} />
								<span className="search-text">快速检索</span>
								<span className="kbd-chip">{kbdLabel}</span>
							</button>
							<UserMenu subject={me.subject} />
						</div>
					</header>
					<div className="view-stage" ref={viewStageRef}>
						<div key={tab} className="view-container view-enter">
							<ErrorBoundary resetKey={tab}>
								<Suspense
									fallback={<div className="view-loading" aria-busy="true" />}
								>
									<Routes>
										{(["approvals", "grants"] as const)
											.filter(allowed)
											.map((page) => (
												<Route
													key={page}
													path={page}
													element={
														<ApprovalsSwitch
															tab={page}
															canReviewGrants={allowed("grants")}
															search={search}
															plans={counts.plans}
															grants={counts.grants}
															plansAtLimit={counts.plansAtLimit}
															onGrants={counts.setGrants}
														/>
													}
												/>
											))}
										{(["registry", "exports"] as const)
											.filter(allowed)
											.map((page) => (
												<Route
													key={page}
													path={page}
													element={
														<ToolsSwitch
															tab={page}
															canReview={allowed("exports")}
															pending={counts.exports}
															onPending={counts.setExports}
														/>
													}
												/>
											))}
										{allowed("status") && (
											<Route
												path="status"
												element={
													<Status
														pendingCount={totalPending}
														plansAtLimit={counts.plansAtLimit}
													/>
												}
											/>
										)}
										{allowed("audit") && (
											<Route path="audit" element={<Audit />} />
										)}
										{allowed("config") && (
											<Route path="config" element={<Config />} />
										)}
										{allowed("governance") && (
											<Route
												path="governance"
												element={<Governance readOnly={!hasRole("admin")} />}
											/>
										)}
										<Route path="account" element={<Account />} />
										{allowed("roles") && (
											<Route
												path="roles"
												element={<Roles readOnly={!hasRole("admin")} />}
											/>
										)}
										{allowed("users") && (
											<Route path="users" element={<Users />} />
										)}
										<Route
											path="*"
											element={<Navigate to={`/${fallback}`} replace />}
										/>
									</Routes>
								</Suspense>
							</ErrorBoundary>
						</div>
					</div>
				</main>
			</div>
			<CommandPalette
				open={paletteOpen}
				onClose={() => setPaletteOpen(false)}
				allowed={allowed}
				onNavigate={go}
				onSelectPlan={(q) => {
					setSearch(q);
					go("approvals");
				}}
			/>
		</>
	);
}
