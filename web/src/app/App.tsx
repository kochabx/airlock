import { Suspense, useEffect } from "react";
import { Route, Routes, useNavigate } from "react-router";
import { AppShell } from "@/app/AppShell.tsx";
import { OAuthConsent, preloadTab } from "@/app/lazy.ts";
import { SignIn } from "@/features/auth/Auth.tsx";
import {
	pendingPlanKey,
	planFromSearch,
	searchWithoutPlan,
} from "@/shared/lib/deeplink.ts";
import { PreferencesProvider } from "@/shared/lib/preferences.tsx";
import { useSession } from "@/shared/lib/session.tsx";
import { useHashTab } from "@/shared/lib/tabs.ts";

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
	if (state.status === "loading")
		return <div className="boot" aria-busy="true" />;
	if (state.status === "signed-out") return <SignIn pending={state.pending} />;
	return (
		<Suspense fallback={<div className="boot" aria-busy="true" />}>
			<Routes>
				<Route path="/oauth" element={<OAuthConsent />} />
				<Route path="*" element={<AppShell />} />
			</Routes>
		</Suspense>
	);
}
