import {
	useCallback,
	useEffect,
	useMemo,
	useState,
	type ReactNode,
} from "react";
import { useFeedback } from "../components/feedback.tsx";
import {
	Badge,
	EmptyRow,
	Modal,
	PageHead,
	RefreshButton,
	Select,
	SkeletonRows,
	Tags,
	Tooltip,
} from "../components/ui.tsx";
import { API, get, peek } from "../lib/api.ts";
import type { Tone } from "../lib/format.ts";
import { useBusy } from "../lib/hooks.ts";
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
	const { hasRole } = useSession();
	const canViewLocks = hasRole("admin", "auditor");
	const [selected, setSelected] = useState<RegistryTool | null>(null);
	const [exports, setExports] = useState<Snapshot["exports"] | null>(null);
	const [locksError, setLocksError] = useState(false);
	const { guard } = useFeedback();
	const [view, setView] = useState<RegistryView | null>(() =>
		peek<RegistryView>(API.registry),
	);
	const [filter, setFilter] = useState<RegistryFilter>(emptyFilter);
	const [loading, run] = useBusy();

	const load = useCallback(
		() =>
			run(() =>
				guard(async () => {
					setView(await get<RegistryView>(API.registry));
				}),
			),
		[run, guard],
	);
	useEffect(() => {
		void load();
	}, [load]);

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
	const set = (patch: Partial<RegistryFilter>) =>
		setFilter((f) => ({ ...f, ...patch }));

	const content = (
		<>
			{!embedded && (
				<PageHead title="工具目录">
					{toggle}
					<RefreshButton busy={loading} onClick={() => void load()} />
				</PageHead>
			)}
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
 <Select label="角色" value={filter.role ?? ""} options={[{value: "", label: "全部角色"}, ...[...new Set((view?.tools ?? []).flatMap((t) => t.roles))].sort().map((value) => ({value, label: value}))]} onChange={(role) => set({role})} />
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
							<tr key={t.name}>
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
						{view === null && <SkeletonRows cols={6} rows={4} />}
						{view !== null && !tools.length && (
							<EmptyRow cols={6} text="没有符合条件的工具" />
						)}
					</tbody>
				</table>
			</div>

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
						{locks.length > 0 && (
							<>
								{exportedTool?.paramLockMode && (
									<p className="detail-line">
										模式 · {exportedTool.paramLockMode}
									</p>
								)}
								{locks.map(([key, value]) => (
									<p className="detail-line mono" key={key}>
										{key} = {JSON.stringify(value)}
									</p>
								))}
							</>
						)}
					</>
				)}
			</Modal>
		</>
	);
	return embedded ? content : <section className="tab">{content}</section>;
}
