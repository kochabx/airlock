import { type ReactNode, useEffect, useMemo, useState } from "react";
import { useFeedback } from "../components/feedback.tsx";
import { SegmentedSwitch } from "../components/SegmentedSwitch.tsx";
import {
	SuggestInput,
	type SuggestOption,
} from "../components/SuggestInput.tsx";
import {
	Badge,
	EmptyRow,
	Icon,
	icons,
	Modal,
	PageHead,
	RefreshButton,
	Select,
	SkeletonRows,
	Tags,
	Tooltip,
} from "../components/ui.tsx";
import { API, get } from "../lib/api.ts";
import {
	batchPutExportTools,
	type ExportRecord,
	listExportTools,
	READ_LIMITS_PRESET,
	type ToolAccess,
	type ToolSpec,
} from "../lib/exports.ts";
import type { Tone } from "../lib/format.ts";
import { useBusy } from "../lib/hooks.ts";
import { queryClient, queryKeys } from "../lib/query.ts";
import {
	emptyFilter,
	filterTools,
	type RegistryFilter,
	toolRisk,
	toolStatus,
} from "../lib/registry.ts";
import { useSession } from "../lib/session.tsx";
import type { RegistryTool, RegistryView, Snapshot } from "../lib/types.ts";
import { transportLabel, transportOptions } from "../lib/upstreams.ts";
import { useConsoleQuery } from "../lib/useConsoleQuery.ts";
import { ConfigImportExportModal } from "./registry/ConfigImportExportModal.tsx";
import { ResourcesPromptsTab } from "./registry/ResourcesPromptsTab.tsx";
import { ToolExportDrawer } from "./registry/ToolExportDrawer.tsx";

const protocols = [{ value: "", label: "全部协议" }, ...transportOptions];

const batchScopeSuggestions: SuggestOption[] = [
	{ value: "namespace", hint: "Kubernetes 命名空间" },
	{ value: "database", hint: "数据库实例 / 库名" },
	{ value: "cluster", hint: "集群维度" },
	{ value: "upstream", hint: "仅按上游粒度控制" },
];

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
	{ value: "available", label: "可调用" },
	{ value: "restricted", label: "受限" },
	{ value: "pending", label: "待审核" },
	{ value: "rejected", label: "已拒绝" },
	{ value: "unexported", label: "未暴露" },
];
const statusTone: Record<string, Tone> = {
	available: "success",
	restricted: "violet",
	pending: "warning",
	rejected: "danger",
	unexported: "neutral",
};
function StatusBadge({ value }: { value: string }) {
	return (
		<Badge tone={statusTone[value] ?? "neutral"}>
			{statuses.find((s) => s.value === value)?.label ?? value}
		</Badge>
	);
}

export function Registry({
	toggle,
	embedded,
}: {
	toggle?: ReactNode;
	embedded?: boolean;
} = {}) {
	const { guard, notify, askTOTP } = useFeedback();
	const [busy, runBatch] = useBusy();
	const { hasRole } = useSession();
	const isAdmin = hasRole("admin");
	const canViewLocks = hasRole("admin", "auditor");
	const [subTab, setSubTab] = useState<"catalog" | "resources">("catalog");
	const [importModalOpen, setImportModalOpen] = useState(false);
	const [selected, setSelected] = useState<RegistryTool | null>(null);
	const [checked, setChecked] = useState<Set<string>>(() => new Set());
	const [batchScope, setBatchScope] = useState("");
	const [batchScopeArg, setBatchScopeArg] = useState("");
	const [exports, setExports] = useState<Snapshot["exports"] | null>(null);
	const [locksError, setLocksError] = useState(false);
	const [filter, setFilter] = useState<RegistryFilter>(emptyFilter);
	const {
		data: view = null,
		isFetching: loading,
		isError,
		refetch: load,
	} = useConsoleQuery({
		queryKey: queryKeys.registry,
		queryFn: ({ signal }) => get<RegistryView>(API.registry, { signal }),
	});
	const { data: exportTools = [] } = useConsoleQuery<ExportRecord<ToolSpec>[]>({
		queryKey: queryKeys.exportTools,
		queryFn: ({ signal }) => listExportTools(signal),
		enabled: isAdmin,
	});
	const exportToolMap = useMemo(
		() => new Map(exportTools.map((r) => [r.id, r])),
		[exportTools],
	);

	useEffect(() => {
		if (!selected || !canViewLocks) return;
		const request = new AbortController();
		void get<Snapshot>(API.snapshot, { signal: request.signal }).then(
			(snapshot) => setExports(snapshot.exports ?? []),
			() => {
				if (!request.signal.aborted) setLocksError(true);
			},
		);
		return () => request.abort();
	}, [selected, canViewLocks]);

	const openDetails = (tool: RegistryTool) => {
		setExports(null);
		setLocksError(false);
		setSelected(tool);
	};
	const exportedTool = exports?.find((tool) => tool.name === selected?.name);
	const locks = Object.entries(exportedTool?.paramLocks ?? {});

	const tools = useMemo(
		() => filterTools(view?.tools ?? [], filter),
		[view, filter],
	);
	const upstreams = useMemo(
		() =>
			[...new Set((view?.tools ?? []).map((t) => t.upstream).filter(Boolean))]
				.sort()
				.map((value) => ({ value, label: value })),
		[view],
	);
	const set = (patch: Partial<RegistryFilter>) =>
		setFilter((f) => ({ ...f, ...patch }));

	const allChecked =
		tools.length > 0 && tools.every((t) => checked.has(t.name));
	const toggleAll = (on: boolean) => {
		setChecked((prev) => {
			const next = new Set(prev);
			for (const t of tools) {
				if (on) next.add(t.name);
				else next.delete(t.name);
			}
			return next;
		});
	};
	const toggleOne = (name: string) => {
		setChecked((prev) => {
			const next = new Set(prev);
			if (next.has(name)) next.delete(name);
			else next.add(name);
			return next;
		});
	};

	const batchExpose = (access: ToolAccess) =>
		runBatch(() =>
			guard(async () => {
				const scopeVal = batchScope.trim();
				if (
					access !== "deny" &&
					scopeVal &&
					!/^[a-z][a-z0-9_-]{0,63}$/.test(scopeVal)
				) {
					throw new Error("作用域只能包含小写字母、数字、_、-，且以字母开头");
				}
				const scopeArgVal = batchScopeArg.trim();
				const byName = new Map((view?.tools ?? []).map((t) => [t.name, t]));
				const items = [...checked]
					.map((name) => byName.get(name))
					.filter((t): t is RegistryTool => Boolean(t))
					.map((t) => {
						const existing = exportToolMap.get(t.name);
						const dot = t.name.indexOf(".");
						const downstreamTool = dot >= 0 ? t.name.slice(dot + 1) : t.name;
						const rawSchema =
							existing?.spec.inputSchema ??
							(t.inputSchema as Record<string, unknown> | undefined);
						const closedSchema = rawSchema
							? {
									...(JSON.parse(JSON.stringify(rawSchema)) as Record<
										string,
										unknown
									>),
									additionalProperties: rawSchema.additionalProperties ?? false,
								}
							: undefined;
						const spec: ToolSpec = {
							...(existing?.spec ?? {}),
							...(access === "read" && !existing ? READ_LIMITS_PRESET : {}),
							name: t.name,
							upstream: existing?.spec.upstream || t.upstream,
							tool: existing?.spec.tool || downstreamTool,
							description:
								existing?.spec.description || t.description || t.name,
							access,
							...(access === "write" ? { approval: true } : {}),
							...(access !== "deny" && scopeVal
								? {
										scope: scopeVal,
										...(scopeArgVal ? { scopeArg: scopeArgVal } : {}),
									}
								: {}),
							...(closedSchema ? { inputSchema: closedSchema } : {}),
						};
						return {
							name: t.name,
							enabled: true,
							version: existing?.version ?? 0,
							spec,
						};
					});
				if (!items.length) return;
				const done = await askTOTP(
					"批量更新工具暴露",
					`请输入管理员 TOTP 验证码以批量更新 ${items.length} 个工具为 ${access}`,
					(code) => batchPutExportTools(items, code),
					"确认",
				);
				if (done === null) return;
				notify(`已批量更新 ${items.length} 个工具为 ${access}`);
				setChecked(new Set());
				setBatchScope("");
				setBatchScopeArg("");
				await Promise.all([
					queryClient.invalidateQueries({ queryKey: queryKeys.exportTools }),
					queryClient.invalidateQueries({ queryKey: queryKeys.registry }),
				]);
			}),
		);

	const content = (
		<>
			{!embedded && (
				<PageHead title="工具目录">
					{toggle}
					{isAdmin && (
						<button
							type="button"
							className="secondary btn-icon-label"
							onClick={() => setImportModalOpen(true)}
						>
							<Icon d={icons.importExport} />
							导入 / 导出 YAML
						</button>
					)}
					<RefreshButton busy={loading} onClick={() => void load()} />
				</PageHead>
			)}
			{isAdmin && (
				<div className="card-head">
					<SegmentedSwitch
						label="工具暴露管理"
						value={subTab}
						options={[
							{ value: "catalog", label: "工具目录" },
							{ value: "resources", label: "资源与提示词" },
						]}
						onChange={setSubTab}
					/>
					{embedded && (
						<button
							type="button"
							className="secondary btn-icon-label"
							onClick={() => setImportModalOpen(true)}
						>
							<Icon d={icons.importExport} />
							导入 / 导出 YAML
						</button>
					)}
				</div>
			)}
			{isAdmin && subTab === "resources" ? (
				<ResourcesPromptsTab />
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
						{canViewLocks && (
							<Select
								label="角色"
								value={filter.role ?? ""}
								options={[
									{ value: "", label: "全部角色" },
									...[...new Set((view?.tools ?? []).flatMap((t) => t.roles))]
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

					{isAdmin && checked.size > 0 && (
						<div className="batch-bar">
							<div className="batch-bar-left">
								<span className="batch-bar-summary">
									已选 <strong>{checked.size}</strong> 项
									<button
										type="button"
										className="ghost small"
										disabled={busy}
										onClick={() => {
											setChecked(new Set());
											setBatchScope("");
											setBatchScopeArg("");
										}}
									>
										取消选择
									</button>
								</span>
								<span className="batch-bar-divider" aria-hidden="true" />
								<div className="batch-scope-fields">
									<span className="batch-scope-label">作用域</span>
									<SuggestInput
										ariaLabel="批量作用域"
										maxLength={64}
										placeholder="可选，如 namespace"
										value={batchScope}
										suggestions={batchScopeSuggestions}
										onChange={(next) => {
											setBatchScope(next);
											if (!next.trim()) setBatchScopeArg("");
										}}
									/>
									{batchScope.trim() && (
										<>
											<span className="batch-scope-label">参数名</span>
											<input
												aria-label="批量作用域参数名"
												maxLength={64}
												placeholder="默认同 scope"
												value={batchScopeArg}
												onChange={(e) => setBatchScopeArg(e.target.value)}
											/>
										</>
									)}
								</div>
							</div>
							<div className="batch-bar-actions">
								<button
									type="button"
									className="primary small"
									disabled={busy}
									onClick={() => void batchExpose("read")}
								>
									批量暴露为只读 (read)
								</button>
								<button
									type="button"
									className="secondary small"
									disabled={busy}
									onClick={() => void batchExpose("write")}
								>
									批量设为写操作 (write)
								</button>
								<button
									type="button"
									className="danger-outline small"
									disabled={busy}
									onClick={() => void batchExpose("deny")}
								>
									批量禁止 (deny)
								</button>
							</div>
						</div>
					)}

					<div className="card table-card">
						<table>
							<thead>
								<tr>
									{isAdmin && (
										<th>
											<input
												type="checkbox"
												aria-label="全选当前工具"
												checked={allChecked}
												onChange={(e) => toggleAll(e.target.checked)}
											/>
										</th>
									)}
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
									<tr key={t.name}>
										{isAdmin && (
											<td>
												<input
													type="checkbox"
													aria-label={`选择 ${t.name}`}
													checked={checked.has(t.name)}
													onChange={() => toggleOne(t.name)}
												/>
											</td>
										)}
										<td>
											<Tooltip content={t.description}>
												<button
													type="button"
													className="ghost small mono"
													onClick={() => openDetails(t)}
												>
													{t.name}
												</button>
											</Tooltip>
										</td>
										<td>{t.upstream}</td>
										<td>{transportLabel(t.protocol)}</td>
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
									<SkeletonRows cols={isAdmin ? 7 : 6} rows={4} />
								)}
								{view === null && isError && (
									<EmptyRow
										cols={isAdmin ? 7 : 6}
										text="加载失败，请刷新重试"
									/>
								)}
								{view !== null && !tools.length && (
									<EmptyRow cols={isAdmin ? 7 : 6} text="没有符合条件的工具" />
								)}
							</tbody>
						</table>
					</div>
				</>
			)}

			{isAdmin && selected ? (
				<ToolExportDrawer
					tool={selected}
					existing={exportToolMap.get(selected.name)}
					downstreamSchema={
						selected.inputSchema as Record<string, unknown> | undefined
					}
					onClose={() => setSelected(null)}
				/>
			) : (
				<Modal
					open={selected !== null}
					title={selected?.name ?? ""}
					onClose={() => setSelected(null)}
				>
					{selected?.description && (
						<p className="detail-line">{selected.description}</p>
					)}
					{selected && (
						<p className="detail-line">
							{selected.upstream} · {transportLabel(selected.protocol)}
						</p>
					)}
					{canViewLocks && (
						<>
							<h3>参数锁</h3>
							{locksError && (
								<p role="alert">读取参数锁失败，请重新打开工具详情。</p>
							)}
							{!locksError && exports === null && (
								<p role="status">正在读取参数锁…</p>
							)}
							{exports !== null && locks.length === 0 && (
								<p className="detail-line">未配置参数锁</p>
							)}
							{locks.length > 0 &&
								locks.map(([key, value]) => (
									<p className="detail-line mono" key={key}>
										{key} = {JSON.stringify(value)}
									</p>
								))}
						</>
					)}
				</Modal>
			)}

			{isAdmin && (
				<ConfigImportExportModal
					open={importModalOpen}
					onClose={() => setImportModalOpen(false)}
				/>
			)}
		</>
	);
	return embedded ? content : <section className="tab">{content}</section>;
}
