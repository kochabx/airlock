import type { ReactNode } from "react";
import { type Tab, useTabNavigation } from "../lib/tabs.ts";
import type { Grant } from "../lib/types.ts";
import {
	Approvals,
	Exports,
	GrantReview,
	preloadTab,
	Registry,
} from "../pages/lazy.ts";
import { SegmentedSwitch } from "./SegmentedSwitch.tsx";

// Pages that share one navigation entry switch between their views with a
// segmented control in a shared stable page head so only the body swaps.

function TabSwitch<T extends Tab>({
	label,
	tab,
	options,
}: {
	label: string;
	tab: T;
	options: {
		value: T;
		label: ReactNode;
		badge?: number | string;
		badgeTitle?: string;
	}[];
}) {
	const go = useTabNavigation();
	return (
		<SegmentedSwitch
			label={label}
			value={tab}
			options={options}
			onChange={go}
			onHover={preloadTab}
		/>
	);
}

export function ApprovalsSwitch({
	tab,
	canReviewGrants,
	search,
	plans,
	grants,
	plansAtLimit,
	onGrants,
}: {
	tab: "approvals" | "grants";
	canReviewGrants: boolean;
	search: string;
	plans: number;
	grants: number;
	plansAtLimit: boolean;
	onGrants: (grants: Grant[]) => void;
}) {
	if (!canReviewGrants) return <Approvals search={search} />;
	const plansBadge = plansAtLimit ? `${plans}+` : plans;
	const toggle = (
		<TabSwitch
			label="审批"
			tab={tab}
			options={[
				{
					value: "approvals",
					label: "变更审批",
					badge: plansBadge,
					badgeTitle: `${plansBadge} 个计划待审批`,
				},
				{
					value: "grants",
					label: "提权审批",
					badge: grants,
					badgeTitle: `${grants} 个提权申请待批准`,
				},
			]}
		/>
	);
	return (
		<section className="tab">
			<div className="page-head">
				<div>
					<h1>{tab === "approvals" ? "审批中心" : "提权审批"}</h1>
					<p>
						{tab === "approvals"
							? "核对写操作计划的 Dry Run 和影响范围，同意后才会执行。"
							: "审批团队成员申请的临时提权窗口，批准后在窗口期内免逐条审批。"}
					</p>
				</div>
				<div className="head-actions">{toggle}</div>
			</div>
			<div key={tab} className="tab-pane">
				{tab === "approvals" ? (
					<Approvals search={search} embedded />
				) : (
					<GrantReview onPending={onGrants} embedded />
				)}
			</div>
		</section>
	);
}

export function ToolsSwitch({
	tab,
	canReview,
	pending,
	onPending,
}: {
	tab: "registry" | "exports";
	canReview: boolean;
	pending: number;
	onPending: (n: number) => void;
}) {
	if (!canReview) return <Registry />;
	const toggle = (
		<TabSwitch
			label="工具"
			tab={tab}
			options={[
				{ value: "registry", label: "工具目录" },
				{
					value: "exports",
					label: "版本审核",
					badge: pending,
					badgeTitle: `${pending} 个工具版本待审核`,
				},
			]}
		/>
	);
	return (
		<section className="tab">
			<div className="page-head">
				<div>
					<h1>{tab === "registry" ? "工具目录" : "工具版本审核"}</h1>
				</div>
				<div className="head-actions">{toggle}</div>
			</div>
			<div key={tab} className="tab-pane">
				{tab === "registry" ? (
					<Registry embedded />
				) : (
					<Exports onPending={onPending} embedded />
				)}
			</div>
		</section>
	);
}
