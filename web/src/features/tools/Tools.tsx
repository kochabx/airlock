import { lazy, type ReactNode, Suspense, useMemo, useState } from "react";
import {
	emptyFilter,
	filterTools,
	type ToolsFilter,
	toolRisk,
	toolStatus,
} from "@/features/tools/filter.ts";
import {
	listAdminTools,
	useSyncToolsMutation,
} from "@/features/tools/queries.ts";
import { ToolModal } from "@/features/tools/ToolModal.tsx";
import {
	transportLabel,
	transportOptions,
} from "@/features/upstreams/upstreams.ts";
import { API, get } from "@/shared/api/client.ts";
import type { Tone } from "@/shared/lib/format.ts";
import { useSession } from "@/shared/lib/session.tsx";
import type { ToolRecord, ToolsView, ToolView } from "@/shared/lib/types.ts";
import { queryKeys } from "@/shared/query/client.ts";
import { useConsoleQuery } from "@/shared/query/useConsoleQuery.ts";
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
const ConfigImportExportModal = lazy(() =>
	import("@/features/tools/ConfigImportExportModal.tsx").then((module) => ({
		default: module.ConfigImportExportModal,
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
	{ value: "discovered", label: "待审核" },
	{ value: "drifted", label: "已漂移" },
	{ value: "disabled", label: "已停用" },
	{ value: "rejected", label: "已拒绝" },
];
const statusTone: Record<string, Tone> = {
	active: "success",
	discovered: "warning",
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

function recordToToolView(rec: ToolRecord): ToolView {
	const desc = rec.pendingDescriptor ?? rec.approvedDescriptor;
	return {
		name: rec.exposedName || `${rec.upstream}.${rec.downstream}`,
		upstream: rec.upstream,
		downstream: rec.downstream,
		protocol: "",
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

export function Tools({
	toggle,
	embedded,
}: {
	toggle?: ReactNode;
	embedded?: boolean;
} = {}) {
	const { hasRole } = useSession();
	const isAdmin = hasRole("admin");
	const canManage = hasRole("admin", "approver");
	const canViewRoles = hasRole("admin", "auditor");
	const [subTab, setSubTab] = useState<"catalog" | "resources">("catalog");
	const [selected, setSelected] = useState<ToolView | null>(null);
	const [snapshotOpen, setSnapshotOpen] = useState(false);
	const [filter, setFilter] = useState<ToolsFilter>(emptyFilter);

	const syncMutation = useSyncToolsMutation();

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

	const mergedTools = useMemo(() => {
		const base: ToolView[] = view?.tools ?? [];
		if (!adminTools.length) return base;
		const byKey = new Map<string, ToolView>();
		for (const t of base) {
			byKey.set(`${t.upstream}/${t.downstream || t.name}`, t);
		}
		for (const rec of adminTools) {
			const key = `${rec.upstream}/${rec.downstream}`;
			const existing = byKey.get(key);
			if (!existing) {
				byKey.set(key, recordToToolView(rec));
			} else if (
				rec.state !== existing.state ||
				rec.version !== existing.version
			) {
				byKey.set(key, {
					...existing,
					state: rec.state,
					version: rec.version,
					injectionSignals: rec.injectionSignals ?? existing.injectionSignals,
					pendingSha256: rec.pendingSha256 ?? existing.pendingSha256,
				});
			}
		}
		return [...byKey.values()];
	}, [view, adminTools]);

	const tools = useMemo(
		() => filterTools(mergedTools, filter),
		[mergedTools, filter],
	);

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
					{isAdmin && (
						<>
							<button
								type="button"
								className="secondary"
								disabled={syncMutation.isPending}
								onClick={() => void syncMutation.mutateAsync()}
							>
								同步上游工具
							</button>
							<button
								type="button"
								className="secondary"
								onClick={() => setSnapshotOpen(true)}
							>
								快照导入/导出
							</button>
						</>
					)}
					<RefreshButton busy={loading} onClick={() => void load()} />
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

					<div className="card table-card">
						<table>
							<thead>
								<tr>
									<th>名称</th>
									<th>上游</th>
									<th>协议</th>
									<th>风险</th>
									<th>角色</th>
									<th>状态</th>
								</tr>
							</thead>
							<tbody>
								{tools.map((t) => (
									<tr key={`${t.upstream}/${t.downstream || t.name}`}>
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
											<StatusBadge value={toolStatus(t)} />
										</td>
									</tr>
								))}
								{view === null && !isError && (
									<SkeletonRows cols={6} rows={4} />
								)}
								{view === null && isError && (
									<EmptyRow cols={6} text="加载失败，请刷新重试" />
								)}
								{view !== null && !tools.length && (
									<EmptyRow cols={6} text="没有符合条件的工具" />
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

			{isAdmin && snapshotOpen && (
				<Suspense fallback={<div className="view-loading" />}>
					<ConfigImportExportModal
						open={snapshotOpen}
						onClose={() => setSnapshotOpen(false)}
					/>
				</Suspense>
			)}
		</>
	);
	return embedded ? content : <section className="tab">{content}</section>;
}
