import { useIsFetching, useQueryClient } from "@tanstack/react-query";
import {
	lazy,
	type ReactNode,
	Suspense,
	useEffect,
	useMemo,
	useState,
} from "react";
import { useSearchParams } from "react-router";
import {
	emptyFilter,
	filterTools,
	type ToolsFilter,
	toolRisk,
	toolStatus,
} from "@/features/tools/filter.ts";
import {
	type BatchToolItem,
	listAdminTools,
	useBatchApproveToolsMutation,
	useBatchRejectToolsMutation,
} from "@/features/tools/queries.ts";
import { ToolModal } from "@/features/tools/ToolModal.tsx";
import {
	transportLabel,
	transportOptions,
} from "@/features/upstreams/upstreams.ts";
import { API, get } from "@/shared/api/client.ts";
import type { Tone } from "@/shared/lib/format.ts";
import { useSession } from "@/shared/lib/session.tsx";
import type {
	Snapshot,
	ToolRecord,
	ToolsView,
	ToolView,
} from "@/shared/lib/types.ts";
import { queryKeys } from "@/shared/query/client.ts";
import { useConsoleQuery } from "@/shared/query/useConsoleQuery.ts";
import { useFeedback } from "@/shared/ui/feedback.tsx";
import { SegmentedSwitch } from "@/shared/ui/SegmentedSwitch.tsx";
import {
	Badge,
	EmptyRow,
	PageHead,
	RefreshButton,
	Select,
	SkeletonRows,
	Tags,
	Tooltip,
} from "@/shared/ui/ui.tsx";

const ResourcesPromptsTab = lazy(() =>
	import("@/features/tools/ResourcesPromptsTab.tsx").then((module) => ({
		default: module.ResourcesPromptsTab,
	})),
);
const ToolDetailDrawer = lazy(() =>
	import("@/features/tools/ToolDetailDrawer.tsx").then((module) => ({
		default: module.ToolDetailDrawer,
	})),
);

const protocols = [{ value: "", label: "全部协议" }, ...transportOptions];

const risks = [
	{ value: "", label: "全部风险" },
	{ value: "low", label: "低" },
	{ value: "medium", label: "中" },
	{ value: "high", label: "高" },
	{ value: "critical", label: "严重" },
];
const riskTone: Record<string, Tone> = {
	low: "success",
	medium: "neutral",
	high: "warning",
	critical: "danger",
};
function Risk({ value }: { value: string }) {
	return (
		<Badge tone={riskTone[value] ?? "neutral"}>
			{risks.find((r) => r.value === value)?.label ?? value}
		</Badge>
	);
}

const statuses = [
	{ value: "", label: "全部状态" },
	{ value: "active", label: "已启用" },
	{ value: "discovered", label: "未启用" },
	{ value: "drifted", label: "已漂移" },
	{ value: "disabled", label: "已停用" },
	{ value: "rejected", label: "已拒绝" },
];
const statusTone: Record<string, Tone> = {
	active: "success",
	discovered: "neutral",
	drifted: "warning",
	disabled: "neutral",
	rejected: "danger",
};
function StatusBadge({ value }: { value: string }) {
	return (
		<Badge tone={statusTone[value] ?? "neutral"}>
			{statuses.find((s) => s.value === value)?.label ?? value}
		</Badge>
	);
}

function recordToToolView(
	rec: ToolRecord,
	protocol: ToolView["protocol"] = "",
): ToolView {
	const desc = rec.pendingDescriptor ?? rec.approvedDescriptor;
	return {
		name: rec.exposedName || `${rec.upstream}.${rec.downstream}`,
		upstream: rec.upstream,
		downstream: rec.downstream,
		protocol,
		state: rec.state,
		description: desc?.description ?? "",
		access: (rec.spec.access ?? "") as ToolView["access"],
		scope: rec.spec.scope ?? "",
		scopeArg: rec.spec.scopeArg,
		impact: rec.spec.impact,
		approval: rec.spec.approval ?? false,
		aliases: rec.spec.aliases,
		keywords: rec.spec.keywords,
		roles: [],
		inputSchema: desc?.inputSchema,
		available: rec.state === "active",
		approvedSha256: rec.approvedSha256,
		pendingSha256: rec.pendingSha256,
		injectionSignals: rec.injectionSignals,
		approvedBy: rec.approvedBy,
		approvedAt: rec.approvedAt,
		version: rec.version,
		timeoutSeconds: rec.spec.timeoutSeconds,
		retries: rec.spec.retries,
		concurrency: rec.spec.concurrency,
		ratePerSecond: rec.spec.ratePerSecond,
		maxBytes: rec.spec.maxBytes,
		maxLines: rec.spec.maxLines,
		cacheSeconds: rec.spec.cacheSeconds,
		maxTokens: rec.spec.maxTokens,
		redactFields: rec.spec.redactFields,
		canonical: rec.spec.canonical,
		secretRef: rec.spec.secretRef,
		dryRunTool: rec.spec.dryRunTool,
		dryRunArgs: rec.spec.dryRunArgs,
		statusTool: rec.spec.statusTool,
		paramLocks: rec.spec.paramLocks,
		contextArgs: rec.spec.contextArgs,
	};
}

function toolKey(t: ToolView): string {
	return `${t.upstream}/${t.downstream || t.name}`;
}

function needsReview(t: ToolView): boolean {
	const s = toolStatus(t);
	return (
		s === "drifted" ||
		(s === "discovered" && (t.injectionSignals?.length ?? 0) > 0)
	);
}

export function Tools({
	toggle,
	embedded,
}: {
	toggle?: ReactNode;
	embedded?: boolean;
} = {}) {
	const { hasRole } = useSession();
	const { confirm, askTOTP, fail, notify } = useFeedback();
	const queryClient = useQueryClient();
	const [searchParams] = useSearchParams();
	const initialUpstream = searchParams.get("upstream") ?? "";
	const isAdmin = hasRole("admin");
	const canManage = hasRole("admin", "approver");
	const canViewRoles = hasRole("admin", "auditor");
	const [subTab, setSubTab] = useState<"catalog" | "resources">("catalog");
	const [selected, setSelected] = useState<ToolView | null>(null);
	const [checkedKeys, setCheckedKeys] = useState<Set<string>>(() => new Set());
	const [onlyAlerts, setOnlyAlerts] = useState(false);
	const [filter, setFilter] = useState<ToolsFilter>(() => ({
		...emptyFilter,
		upstream: initialUpstream,
	}));

	useEffect(() => {
		setFilter((f) =>
			f.upstream === initialUpstream ? f : { ...f, upstream: initialUpstream },
		);
	}, [initialUpstream]);

	const batchApproveMutation = useBatchApproveToolsMutation();
	const batchRejectMutation = useBatchRejectToolsMutation();
	const batchBusy =
		batchApproveMutation.isPending || batchRejectMutation.isPending;

	const {
		data: view = null,
		isFetching: loading,
		isError,
		refetch: load,
	} = useConsoleQuery({
		queryKey: queryKeys.tools,
		queryFn: ({ signal }) => get<ToolsView>(API.tools, { signal }),
	});

	const { data: adminTools = [] } = useConsoleQuery<ToolRecord[]>({
		queryKey: queryKeys.adminTools,
		queryFn: ({ signal }) => listAdminTools(undefined, signal),
		enabled: canManage || canViewRoles,
	});

	const { data: snapshot } = useConsoleQuery<Snapshot>({
		queryKey: [...queryKeys.upstreams, "protocols"],
		queryFn: ({ signal }) =>
			get<Snapshot>(API.snapshot, { signal }).catch(() => ({})),
		enabled: canManage || canViewRoles,
	});

	const resourcesBusy =
		useIsFetching({ queryKey: queryKeys.adminResources }) +
			useIsFetching({ queryKey: queryKeys.adminPrompts }) >
		0;

	const handleRefresh = () => {
		if (subTab === "resources") {
			void queryClient.invalidateQueries({
				queryKey: queryKeys.adminResources,
			});
			void queryClient.invalidateQueries({
				queryKey: queryKeys.adminPrompts,
			});
			return;
		}
		void load();
		if (canManage || canViewRoles) {
			void queryClient.invalidateQueries({ queryKey: queryKeys.adminTools });
		}
	};

	const mergedTools = useMemo(() => {
		const base: ToolView[] = view?.tools ?? [];
		const protocolByUpstream = new Map<string, ToolView["protocol"]>();
		for (const u of snapshot?.upstreams ?? []) {
			if (u.name && u.transport) {
				protocolByUpstream.set(u.name, u.transport as ToolView["protocol"]);
			}
		}
		for (const t of base) {
			if (t.upstream && t.protocol) {
				protocolByUpstream.set(t.upstream, t.protocol);
			}
		}
		if (!adminTools.length) return base;
		const byKey = new Map<string, ToolView>();
		for (const t of base) {
			byKey.set(`${t.upstream}/${t.downstream || t.name}`, t);
		}
		for (const rec of adminTools) {
			const key = `${rec.upstream}/${rec.downstream}`;
			const existing = byKey.get(key);
			const proto = protocolByUpstream.get(rec.upstream) ?? "";
			if (!existing) {
				byKey.set(key, recordToToolView(rec, proto));
			} else if (
				rec.state !== existing.state ||
				rec.version !== existing.version ||
				(!existing.protocol && proto)
			) {
				byKey.set(key, {
					...existing,
					protocol: existing.protocol || proto,
					state: rec.state,
					version: rec.version,
					injectionSignals: rec.injectionSignals ?? existing.injectionSignals,
					pendingSha256: rec.pendingSha256 ?? existing.pendingSha256,
				});
			}
		}
		return [...byKey.values()];
	}, [view, adminTools, snapshot]);

	const alertTools = useMemo(
		() => mergedTools.filter(needsReview),
		[mergedTools],
	);

	const tools = useMemo(() => {
		const filtered = filterTools(mergedTools, filter);
		return onlyAlerts ? filtered.filter(needsReview) : filtered;
	}, [mergedTools, filter, onlyAlerts]);

	const reviewableTools = useMemo(
		() => tools.filter((t) => toolStatus(t) !== "active"),
		[tools],
	);
	const selectedTools = useMemo(
		() => reviewableTools.filter((t) => checkedKeys.has(toolKey(t))),
		[reviewableTools, checkedKeys],
	);
	const flaggedTools = useMemo(
		() => selectedTools.filter((t) => (t.injectionSignals?.length ?? 0) > 0),
		[selectedTools],
	);
	const allReviewableChecked =
		reviewableTools.length > 0 &&
		selectedTools.length === reviewableTools.length;

	const toggleRow = (key: string) => {
		setCheckedKeys((prev) => {
			const next = new Set(prev);
			if (next.has(key)) next.delete(key);
			else next.add(key);
			return next;
		});
	};

	const toggleAllReviewable = () => {
		setCheckedKeys((prev) => {
			const next = new Set(prev);
			if (allReviewableChecked) {
				for (const t of reviewableTools) next.delete(toolKey(t));
			} else {
				for (const t of reviewableTools) next.add(toolKey(t));
			}
			return next;
		});
	};

	const toBatchItems = (list: ToolView[]): BatchToolItem[] =>
		list.map((t) => ({
			upstream: t.upstream,
			downstream: t.downstream || t.name.split(".").slice(1).join("."),
			sha256: t.pendingSha256 || t.approvedSha256 || "",
			version: t.version ?? 0,
		}));

	const clearSucceededKeys = (
		list: ToolView[],
		failed: { upstream: string; downstream: string }[] = [],
	) => {
		const failedSet = new Set(
			failed.map((f) => `${f.upstream}/${f.downstream}`),
		);
		setCheckedKeys((prev) => {
			const next = new Set(prev);
			for (const t of list) {
				const downstream = t.downstream || t.name.split(".").slice(1).join(".");
				if (!failedSet.has(`${t.upstream}/${downstream}`)) {
					next.delete(toolKey(t));
				}
			}
			return next;
		});
	};

	const handleBatchApprove = async () => {
		if (!selectedTools.length) return;
		if (flaggedTools.length > 0) {
			const ok = await confirm(
				"确认批量批准含注入信号的工具",
				`以下 ${flaggedTools.length} 个工具检测到潜在提示词注入信号：${flaggedTools.map((t) => t.name).join("、")}。确认仍要批准并启用吗？`,
				"继续批准",
			);
			if (!ok) return;
		}
		try {
			const res = await batchApproveMutation.mutateAsync({
				items: toBatchItems(selectedTools),
			});
			if (!res || typeof res !== "object") return;
			const okCount = res.approved?.length ?? 0;
			const failCount = res.failed?.length ?? 0;
			if (failCount > 0) {
				notify(
					`已批量启用 ${okCount} 个工具，${failCount} 个失败（${res.failed?.map((f) => `${f.upstream}/${f.downstream}`).join("、")}）`,
				);
			} else {
				notify(`已批量启用 ${okCount} 个工具`);
			}
			clearSucceededKeys(selectedTools, res.failed);
		} catch {
			// Handled by useConsoleMutation.
		}
	};

	const handleBatchReject = async () => {
		if (!selectedTools.length) return;
		const ok = await confirm(
			"批量拒绝工具",
			`确认拒绝选中的 ${selectedTools.length} 个工具吗？拒绝后需要重新批准才能启用。`,
			"拒绝",
		);
		if (!ok) return;
		const items = toBatchItems(selectedTools);
		const res = await askTOTP(
			"批量拒绝工具",
			`输入验证码以拒绝选中的 ${selectedTools.length} 个工具。`,
			(totp) => batchRejectMutation.mutateAsync({ items, totp }),
			"拒绝",
		).catch((err) => {
			fail(err);
			return null;
		});
		if (!res || typeof res !== "object") return;
		const okCount = res.rejected?.length ?? 0;
		const failCount = res.failed?.length ?? 0;
		if (failCount > 0) {
			notify(`已批量拒绝 ${okCount} 个工具，${failCount} 个失败`);
		} else {
			notify(`已批量拒绝 ${okCount} 个工具`);
		}
		clearSucceededKeys(selectedTools, res.failed);
	};

	const upstreams = useMemo(
		() =>
			[...new Set(mergedTools.map((t) => t.upstream).filter(Boolean))]
				.sort()
				.map((value) => ({ value, label: value })),
		[mergedTools],
	);

	const set = (patch: Partial<ToolsFilter>) =>
		setFilter((f) => ({ ...f, ...patch }));

	const content = (
		<>
			{!embedded && (
				<PageHead title="工具目录">
					{toggle}
					<RefreshButton
						busy={subTab === "resources" ? resourcesBusy : loading}
						onClick={handleRefresh}
					/>
				</PageHead>
			)}
			{isAdmin && (
				<div className="card-head">
					<SegmentedSwitch
						label="工具目录管理"
						value={subTab}
						options={[
							{ value: "catalog", label: "工具目录" },
							{ value: "resources", label: "资源与提示词" },
						]}
						onChange={setSubTab}
					/>
				</div>
			)}
			{isAdmin && subTab === "resources" ? (
				<Suspense fallback={<div className="view-loading" />}>
					<ResourcesPromptsTab />
				</Suspense>
			) : (
				<>
					<div className="card filters">
						<label className="field">
							搜索{" "}
							<input
								placeholder="名称、描述、上游…"
								maxLength={128}
								value={filter.text}
								onChange={(e) => set({ text: e.target.value })}
							/>
						</label>
						<Select
							label="上游"
							value={filter.upstream}
							options={[{ value: "", label: "全部上游" }, ...upstreams]}
							onChange={(upstream) => set({ upstream })}
						/>
						<Select
							label="协议"
							value={filter.protocol}
							options={protocols}
							onChange={(protocol) => set({ protocol })}
						/>
						<Select
							label="风险"
							value={filter.risk}
							options={risks}
							onChange={(risk) => set({ risk })}
						/>
						<Select
							label="状态"
							value={filter.status}
							options={statuses}
							onChange={(status) => set({ status })}
						/>
						{canViewRoles && (
							<Select
								label="角色"
								value={filter.role ?? ""}
								options={[
									{ value: "", label: "全部角色" },
									...[...new Set(mergedTools.flatMap((t) => t.roles))]
										.sort()
										.map((value) => ({ value, label: value })),
								]}
								onChange={(role) => set({ role })}
							/>
						)}
						{embedded && (
							<RefreshButton busy={loading} onClick={() => void load()} />
						)}
					</div>

					{canManage && alertTools.length > 0 && (
						<div className="alert error" role="alert">
							<span>
								检测到 {alertTools.length}{" "}
								个工具存在契约漂移或注入风险，请及时审核。
							</span>
							<button
								type="button"
								className="secondary small"
								onClick={() => setOnlyAlerts((v) => !v)}
							>
								{onlyAlerts ? "显示全部" : "仅看异常"}
							</button>
						</div>
					)}

					<div className="card table-card">
						{canManage && selectedTools.length > 0 && (
							<div className="card-head">
								<div className="inline-row">
									<span>已选 {selectedTools.length} 项</span>
									{flaggedTools.length > 0 && (
										<Badge tone="danger">
											含 {flaggedTools.length} 项注入风险
										</Badge>
									)}
								</div>
								<div className="inline-row">
									<button
										type="button"
										className="primary small"
										disabled={batchBusy}
										onClick={() => void handleBatchApprove()}
									>
										批量启用 ({selectedTools.length})
									</button>
									<button
										type="button"
										className="danger small"
										disabled={batchBusy}
										onClick={() => void handleBatchReject()}
									>
										批量拒绝 ({selectedTools.length})
									</button>
									<button
										type="button"
										className="ghost small"
										disabled={batchBusy}
										onClick={() => setCheckedKeys(new Set())}
									>
										取消选择
									</button>
								</div>
							</div>
						)}
						<table>
							<thead>
								<tr>
									{canManage && (
										<th>
											<input
												type="checkbox"
												aria-label="全选未启用工具"
												disabled={reviewableTools.length === 0}
												checked={allReviewableChecked}
												onChange={toggleAllReviewable}
											/>
										</th>
									)}
									<th>名称</th>
									<th>上游</th>
									<th>协议</th>
									<th>风险</th>
									<th>角色</th>
									<th>状态</th>
									{canManage && <th>操作</th>}
								</tr>
							</thead>
							<tbody>
								{tools.map((t) => {
									const key = toolKey(t);
									const status = toolStatus(t);
									const reviewRequired = needsReview(t);
									const reviewable = status !== "active";
									return (
										<tr key={key}>
											{canManage && (
												<td>
													<input
														type="checkbox"
														aria-label={`选择 ${t.name}`}
														disabled={!reviewable}
														title={
															!reviewable
																? "已启用工具请通过右侧「管理」操作"
																: undefined
														}
														checked={reviewable && checkedKeys.has(key)}
														onChange={() => reviewable && toggleRow(key)}
													/>
												</td>
											)}
											<td>
												<Tooltip content={t.description}>
													<button
														type="button"
														className="ghost small mono"
														onClick={() => setSelected(t)}
													>
														{t.name}
													</button>
												</Tooltip>
											</td>
											<td>{t.upstream}</td>
											<td>
												{t.protocol ? (
													transportLabel(t.protocol)
												) : (
													<span className="dim">—</span>
												)}
											</td>
											<td>
												{t.access ? (
													<Risk value={toolRisk(t)} />
												) : (
													<span className="dim">—</span>
												)}
											</td>
											<td>
												{t.roles.length ? (
													<Tags values={t.roles} />
												) : (
													<span className="dim">—</span>
												)}
											</td>
											<td>
												<StatusBadge value={status} />
											</td>
											{canManage && (
												<td>
													<button
														type="button"
														className={
															reviewRequired
																? "primary small"
																: "secondary small"
														}
														onClick={() => setSelected(t)}
													>
														{reviewRequired
															? "审核"
															: status !== "active"
																? "启用"
																: "管理"}
													</button>
												</td>
											)}
										</tr>
									);
								})}
								{view === null && !isError && (
									<SkeletonRows cols={canManage ? 8 : 6} rows={4} />
								)}
								{view === null && isError && (
									<EmptyRow
										cols={canManage ? 8 : 6}
										text="加载失败，请刷新重试"
									/>
								)}
								{view !== null && !tools.length && (
									<EmptyRow
										cols={canManage ? 8 : 6}
										text="没有符合条件的工具"
									/>
								)}
							</tbody>
						</table>
					</div>
				</>
			)}

			{canManage && selected ? (
				<Suspense fallback={<div className="view-loading" />}>
					<ToolDetailDrawer tool={selected} onClose={() => setSelected(null)} />
				</Suspense>
			) : (
				<ToolModal selected={selected} onClose={() => setSelected(null)} />
			)}
		</>
	);
	return embedded ? content : <section className="tab">{content}</section>;
}
