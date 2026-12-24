import { useQueryClient } from "@tanstack/react-query";
import { Suspense, useCallback, useEffect, useRef, useState } from "react";
import { AppRoutes } from "@/app/AppRoutes.tsx";
import { CommandPalette } from "@/app/CommandPalette.tsx";
import { preloadTab } from "@/app/lazy.ts";
import { Sidebar } from "@/app/Sidebar.tsx";
import { Topbar } from "@/app/Topbar.tsx";
import { API, get } from "@/shared/api/client.ts";
import { useMe, useSession } from "@/shared/lib/session.tsx";
import {
	canOpen,
	type Tab,
	useHashTab,
	useTabNavigation,
} from "@/shared/lib/tabs.ts";
import { queryKeys } from "@/shared/query/client.ts";
import { usePendingCounts } from "@/shared/query/usePendingCounts.ts";
import { ErrorBoundary } from "@/shared/ui/ErrorBoundary.tsx";

const navPrefetch: Partial<Record<Tab, [readonly unknown[], string][]>> = {
	approvals: [[queryKeys.approvals, API.recentApprovals]],
	status: [[queryKeys.status, API.status]],
	registry: [[queryKeys.registry, API.registry]],
	roles: [[queryKeys.roles, API.roles]],
};

function usePrefetchTab() {
	const qc = useQueryClient();
	return useCallback(
		(tab: Tab) => {
			preloadTab(tab);
			for (const [queryKey, path] of navPrefetch[tab] ?? []) {
				void qc
					.query({
						queryKey,
						queryFn: ({ signal }) => get(path, { signal }),
					})
					.catch(() => undefined);
			}
		},
		[qc],
	);
}

export function AppShell() {
	const me = useMe();
	const { hasRole } = useSession();
	const go = useTabNavigation();
	const prefetchTab = usePrefetchTab();
	const allowed = useCallback((t: Tab) => canOpen(t, hasRole), [hasRole]);
	const hashTab = useHashTab();
	const fallback: Tab = allowed("status")
		? "status"
		: allowed("approvals")
			? "approvals"
			: "registry";
	const tab: Tab = hashTab && allowed(hashTab) ? hashTab : fallback;
	const viewStageRef = useRef<HTMLDivElement>(null);

	useEffect(() => {
		prefetchTab(tab);
		viewStageRef.current?.scrollTo({ top: 0 });
	}, [tab, prefetchTab]);

	const [search, setSearch] = useState("");
	const [paletteOpen, setPaletteOpen] = useState(false);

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

	const counts = usePendingCounts(
		allowed("approvals"),
		allowed("exports"),
		allowed("grants"),
		allowed("status"),
		tab === "status" && allowed("status"),
	);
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

	const navTab: Tab =
		tab === "grants" ? "approvals" : tab === "exports" ? "registry" : tab;
	const [sidebarCollapsed, setSidebarCollapsed] = useState(() => {
		try {
			return sessionStorage.getItem("airlock.sidebarCollapsed") === "1";
		} catch {
			return false;
		}
	});
	useEffect(() => {
		try {
			sessionStorage.setItem(
				"airlock.sidebarCollapsed",
				sidebarCollapsed ? "1" : "0",
			);
		} catch {
			// Ignore storage failures in restricted contexts.
		}
	}, [sidebarCollapsed]);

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
				<Sidebar
					navTab={navTab}
					collapsed={sidebarCollapsed}
					onToggleCollapsed={() => setSidebarCollapsed((c) => !c)}
					allowed={allowed}
					onPrefetch={prefetchTab}
					onSelect={(t) => go(landing(t))}
					plans={counts.plans}
					plansAtLimit={counts.plansAtLimit}
					grants={counts.grants}
					exportsCount={counts.exports}
				/>
				<main className="workspace">
					<Topbar
						subject={me.subject}
						kbdLabel={kbdLabel}
						onOpenPalette={() => setPaletteOpen(true)}
					/>
					<div className="view-stage" ref={viewStageRef}>
						<div key={tab} className="view-container view-enter">
							<ErrorBoundary resetKey={tab}>
								<Suspense
									fallback={<div className="view-loading" aria-busy="true" />}
								>
									<AppRoutes
										allowed={allowed}
										isAdmin={hasRole("admin")}
										fallback={fallback}
										search={search}
										counts={counts}
										totalPending={totalPending}
									/>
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
