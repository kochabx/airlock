import { Navigate, Route, Routes } from "react-router";
import {
	Account,
	Audit,
	Config,
	Governance,
	Roles,
	Status,
	Users,
} from "@/app/lazy.ts";
import { ApprovalsSwitch, ToolsSwitch } from "@/app/Switches.tsx";
import type { Tab } from "@/shared/lib/tabs.ts";
import type { Grant } from "@/shared/lib/types.ts";

export function AppRoutes({
	allowed,
	isAdmin,
	fallback,
	search,
	counts,
	totalPending,
}: {
	allowed: (t: Tab) => boolean;
	isAdmin: boolean;
	fallback: Tab;
	search: string;
	counts: {
		plans: number;
		grants: number;
		exports: number;
		plansAtLimit: boolean;
		statusStreamActive: boolean;
		statusStreamFailed: boolean;
		setGrants: (list: Grant[]) => void;
		setExports: (count: number) => void;
	};
	totalPending: number;
}) {
	return (
		<Routes>
			{(["approvals", "grants"] as const).filter(allowed).map((page) => (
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
			{(["registry", "exports"] as const).filter(allowed).map((page) => (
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
							streamManaged={counts.statusStreamActive}
							streamFailed={counts.statusStreamFailed}
						/>
					}
				/>
			)}
			{allowed("audit") && <Route path="audit" element={<Audit />} />}
			{allowed("config") && <Route path="config" element={<Config />} />}
			{allowed("governance") && (
				<Route path="governance" element={<Governance readOnly={!isAdmin} />} />
			)}
			<Route path="account" element={<Account />} />
			{allowed("roles") && (
				<Route path="roles" element={<Roles readOnly={!isAdmin} />} />
			)}
			{allowed("users") && <Route path="users" element={<Users />} />}
			<Route path="*" element={<Navigate to={`/${fallback}`} replace />} />
		</Routes>
	);
}
