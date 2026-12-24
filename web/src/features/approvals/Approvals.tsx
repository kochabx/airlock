import { type ReactNode, useCallback, useEffect, useState } from "react";
import {
	type Filter,
	filterLabels,
	filters,
} from "@/features/approvals/filters.ts";
import { PlanDrawer } from "@/features/approvals/PlanDrawer.tsx";
import { Expiry, PlanIcon, Quorum } from "@/features/approvals/parts.tsx";
import { Stats } from "@/features/approvals/Stats.tsx";
import { API, get, resourcePath } from "@/shared/api/client.ts";
import { pendingPlanKey } from "@/shared/lib/deeplink.ts";
import { byNewest, label, shortID } from "@/shared/lib/format.ts";
import { useLatest, useNow } from "@/shared/lib/hooks.ts";
import { useSession } from "@/shared/lib/session.tsx";
import type { Plan } from "@/shared/lib/types.ts";
import { queryKeys } from "@/shared/query/client.ts";
import { useConsoleQuery } from "@/shared/query/useConsoleQuery.ts";
import { useFeedback } from "@/shared/ui/feedback.tsx";
import { SegmentedSwitch } from "@/shared/ui/SegmentedSwitch.tsx";
import { Badge, Icon, icons } from "@/shared/ui/ui.tsx";

// Approvals. One list call (all states, newest 200) feeds the stat cards,
// the filter counts and the rows; filtering and search are local.

function matches(p: Plan, q: string): boolean {
	if (!q) return true;
	return [p.id, p.tool, p.owner, p.impact, p.traceId].some((v) =>
		String(v || "")
			.toLowerCase()
			.includes(q),
	);
}

export function Approvals({
	search,
	toggle,
	embedded,
}: {
	search: string;
	toggle?: ReactNode;
	embedded?: boolean;
}) {
	const { guard, notify, fail } = useFeedback();
	const { state } = useSession();
	const {
		data,
		isFetching: loading,
		isError,
		refetch: load,
	} = useConsoleQuery({
		queryKey: queryKeys.approvals,
		queryFn: ({ signal }) =>
			get<{ plans?: Plan[] }>(API.recentApprovals, { signal }),
	});
	const plans = data ? byNewest(data.plans ?? [], (p) => p.created) : null;
	const [filter, setFilter] = useState<Filter>("planned");
	const [selected, setSelected] = useState<Plan | null>(null);
	const closeDrawer = useCallback(() => setSelected(null), []);
	const q = search.trim().toLowerCase();

	const [, runOpen] = useLatest();

	const open = useCallback(
		(id: string) =>
			runOpen(async (signal) => {
				const plan = await get<Plan>(resourcePath(API.approvals, id), {
					signal,
				});
				setSelected(plan);
				return plan;
			}),
		[runOpen],
	);

	// Deep link: /ui/?plan=<id> from a notification, kept across sign-in.
	useEffect(() => {
		const id = sessionStorage.getItem(pendingPlanKey);
		if (!id || state.status !== "active") return;
		open(id)
			.then((plan) => {
				if (!plan) return;
				sessionStorage.removeItem(pendingPlanKey);
				setFilter(
					(Object.keys(filters) as Filter[]).find(
						(k) => k && filters[k](plan),
					) ?? "",
				);
				notify(
					plan.state === "planned"
						? "请核对 Dry Run 后填写 TOTP 审批"
						: "当前状态：" + (label(plan.state) || plan.state),
					"已定位计划 " + shortID(id),
				);
			})
			.catch((err) =>
				fail(new Error("无法打开计划 " + id + "：" + (err as Error).message)),
			);
	}, [open, notify, fail, state.status]);

	const list = plans ?? [];
	const shown = list.filter(filters[filter]).filter((p) => matches(p, q));
	const hasExpiring = shown.some((p) => p.state === "planned");
	// Countdown bars tick only while some visible row has one.
	const now = useNow(1000, hasExpiring);

	const content = (
		<>
			{!embedded && (
				<div className="page-head">
					<div>
						<h1>审批中心</h1>
					</div>
					{toggle && <div className="head-actions">{toggle}</div>}
				</div>
			)}
			<Stats plans={list} />
			<div className="filter-row">
				<SegmentedSwitch
					label="计划状态"
					value={filter}
					className="segmented-control"
					options={filterLabels.map(([value, label]) => ({
						value,
						label,
						badge:
							value === ""
								? undefined
								: list.filter(filters[value]).length || undefined,
					}))}
					onChange={setFilter}
				/>
				<button
					type="button"
					className={"btn btn-secondary" + (loading ? " busy" : "")}
					onClick={() => void load()}
					aria-busy={loading}
					disabled={loading}
				>
					刷新
				</button>
			</div>
			<div className="approval-stack">
				{plans === null && isError && (
					<div className="floating-card empty-state">加载失败，请刷新重试</div>
				)}
				{plans === null &&
					!isError &&
					[0, 1, 2].map((i) => (
						<div key={i} className="floating-card plan-row skeleton">
							<span className="sk block" />
							<span>
								<span className="sk" />
								<span className="sk short" />
							</span>
						</div>
					))}
				{shown.map((p) => (
					<article
						key={p.id}
						className={
							"floating-card approval-card" +
							(p.id === selected?.id ? " selected" : "")
						}
						onClick={() => void guard(() => open(p.id))}
						onKeyDown={(e) => {
							if (e.key === "Enter" || e.key === " ") {
								e.preventDefault();
								void guard(() => open(p.id));
							}
						}}
					>
						<div className="approval-card-head">
							<div className="approval-card-title-row">
								<PlanIcon plan={p} />
								<div>
									<div className="approval-card-title">{p.tool}</div>
									<div className="approval-card-meta">
										<span>
											上游：<strong>{p.connector || "—"}</strong>
										</span>
										<span>
											主体：<strong>{p.owner || "—"}</strong>
										</span>
										<span>
											范围：<strong>{p.impact || "—"}</strong>
										</span>
										<Quorum plan={p} />
									</div>
								</div>
							</div>
							<Badge value={p.state} />
						</div>
						<div className="code-block">
							{`plan: ${p.id}${p.traceId ? ` · trace: ${p.traceId}` : ""}`}
						</div>
						<div className="approval-card-foot">
							<Expiry plan={p} now={now} />
							<div className="approval-card-actions">
								<button
									type="button"
									className="btn btn-primary"
									aria-label={`${p.tool} ${p.state === "planned" ? "审查并审批" : "查看详情"}`}
									onClick={(e) => {
										e.stopPropagation();
										void guard(() => open(p.id));
									}}
								>
									{p.state === "planned" ? "审查并审批" : "查看详情"}
								</button>
							</div>
						</div>
					</article>
				))}
				{plans !== null && !shown.length && (
					<div className="floating-card empty-state">
						<Icon d={q ? icons.search : icons.ok} />
						<div>
							<b>
								{q
									? "没有匹配“" + q + "”的计划"
									: filter === "planned"
										? "暂无待审批的计划"
										: "没有该状态的计划"}
							</b>
						</div>
						<div className="dim" style={{ marginTop: 4 }}>
							{q
								? "搜索覆盖工具、发起人、影响范围、计划 ID 与 traceId"
								: "新计划到达时会出现在这里"}
						</div>
					</div>
				)}
			</div>
			{selected && (
				<PlanDrawer
					plan={selected}
					onClose={closeDrawer}
					onChanged={async (id) => {
						const [fresh] = await Promise.all([open(id), load()]);
						return fresh;
					}}
				/>
			)}
		</>
	);
	return embedded ? content : <section className="tab">{content}</section>;
}
