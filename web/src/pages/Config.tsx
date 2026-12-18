import { useQueryClient } from "@tanstack/react-query";
import { lazy, Suspense, useState } from "react";
import { useFeedback } from "../components/feedback.tsx";
import {
	Badge,
	EmptyRow,
	Icon,
	icons,
	Modal,
	PageHead,
	RefreshButton,
	SkeletonRows,
	Tags,
	Tooltip,
} from "../components/ui.tsx";
import { API, ApiError, get } from "../lib/api.ts";
import { usePending } from "../lib/hooks.ts";
import { queryKeys } from "../lib/query.ts";
import { useSession } from "../lib/session.tsx";
import type {
	DynamicUpstream,
	Snapshot,
	UpstreamCapabilities,
	UpstreamHistoryEntry,
} from "../lib/types.ts";
import {
	deleteUpstream,
	listUpstreamHistory,
	rollbackUpstream,
	transportLabel,
} from "../lib/upstreams.ts";
import { useConsoleQuery } from "../lib/useConsoleQuery.ts";

const Generator = lazy(() =>
	import("./Generator.tsx").then((module) => ({ default: module.Generator })),
);
const UpstreamWizard = lazy(() =>
	import("./upstreams/UpstreamWizard.tsx").then((module) => ({
		default: module.UpstreamWizard,
	})),
);

interface ConfigView {
	snapshot: Snapshot;
	dynamic: DynamicUpstream[];
	managedEnabled: boolean;
}

export function Config() {
	const { hasRole } = useSession();
	const isAdmin = hasRole("admin");
	const queryClient = useQueryClient();
	const viewKey = [...queryKeys.upstreams, isAdmin];
	const { guard, notify, confirm, askTOTP } = useFeedback();
	const [wizardOpen, setWizardOpen] = useState(false);
	const [generatorOpen, setGeneratorOpen] = useState(false);
	const [editing, setEditing] = useState<DynamicUpstream | null>(null);
	const [historyTarget, setHistoryTarget] = useState<string | null>(null);
	const [history, setHistory] = useState<UpstreamHistoryEntry[]>([]);
	const {
		data: view,
		isFetching: busy,
		isError,
		refetch: load,
	} = useConsoleQuery<ConfigView>({
		queryKey: viewKey,
		queryFn: async ({ signal }) => {
			const [snapshot, managed] = await Promise.all([
				get<Snapshot>(API.snapshot, { signal }),
				isAdmin
					? get<{ upstreams?: DynamicUpstream[] }>(API.upstreams, {
							signal,
						}).catch(async (error: unknown) => {
							if (error instanceof ApiError && error.status === 404)
								return null;
							if (error instanceof ApiError && error.status === 503) {
								const caps = await get<UpstreamCapabilities>(
									API.upstreamCapabilities,
									{ signal },
								);
								if (!caps.enabled) return null;
							}
							throw error;
						})
					: Promise.resolve(null),
			]);
			return {
				snapshot,
				managedEnabled: managed !== null,
				dynamic: managed?.upstreams ?? [],
			};
		},
	});
	const { snapshot, dynamic = [], managedEnabled = false } = view ?? {};
	const {
		data: caps,
		isError: capsError,
		isFetching: capsLoading,
		refetch: loadCaps,
	} = useConsoleQuery({
		queryKey: [...queryKeys.upstreams, "capabilities"],
		queryFn: ({ signal }) =>
			get<UpstreamCapabilities>(API.upstreamCapabilities, { signal }),
		enabled: isAdmin && wizardOpen,
	});
	const wizardTitle = editing ? `编辑上游：${editing.name}` : "安装动态上游";
	const wizardLoading = (
		<Modal open title={wizardTitle} onClose={() => setWizardOpen(false)}>
			<p role="status">正在加载表单…</p>
		</Modal>
	);

	usePending("sync", () => void load());

	const handleDelete = (u: DynamicUpstream) =>
		void guard(async () => {
			if (
				!(await confirm(
					"删除上游",
					`确认删除动态上游「${u.name}」？关联的动态导出配置（工具、规则、资源、提示词）也将一并删除。`,
					"删除",
				))
			)
				return;
			const done = await askTOTP(
				"删除上游",
				`请输入管理员 TOTP 验证码以删除「${u.name}」`,
				(code) => deleteUpstream(u.name, code),
				"删除",
			);
			if (done === null) return;
			notify(`已删除 ${u.name}，后台同步中`);
			await load();
		});

	const openHistory = (name: string) =>
		void guard(async () => {
			setHistory(await listUpstreamHistory(name));
			setHistoryTarget(name);
		});

	const handleRollback = (name: string, version: number) =>
		void guard(async () => {
			if (
				!(await confirm(
					"回滚版本",
					`确认将 ${name} 回滚至版本 ${version}？`,
					"回滚",
				))
			)
				return;
			const done = await askTOTP(
				"回滚版本",
				`请输入管理员 TOTP 验证码以将 ${name} 回滚至 v${version}`,
				(code) => rollbackUpstream(name, version, code),
				"回滚",
			);
			if (done === null) return;
			notify(`${name} 已回滚至版本 ${version}，后台同步中`);
			setHistoryTarget(null);
			await load();
		});

	const s = snapshot ?? {};
	const effective = new Map(
		(s.upstreams ?? []).map((upstream) => [upstream.name, upstream]),
	);
	const managed = new Map(
		(isAdmin && managedEnabled ? dynamic : []).map((upstream) => [
			upstream.name,
			upstream,
		]),
	);
	const upstreamNames = [
		...new Set([...effective.keys(), ...managed.keys()]),
	].sort();
	return (
		<section className="tab">
			<PageHead title="上游配置">
				{isAdmin && (
					<button
						type="button"
						className="secondary btn-icon-label"
						onClick={() => setGeneratorOpen(true)}
					>
						<Icon d={icons.download} />
						导出 YAML
					</button>
				)}
				<RefreshButton busy={busy} onClick={() => void load()} />
			</PageHead>
			<div className="card table-card">
				<div className="card-head">
					<h2>上游</h2>
					{isAdmin && managedEnabled && (
						<button
							type="button"
							className="small"
							onClick={() => {
								setEditing(null);
								setWizardOpen(true);
							}}
						>
							安装上游
						</button>
					)}
				</div>
				<table>
					<thead>
						<tr>
							<th>名称</th>
							<th>来源</th>
							<th>协议</th>
							<th>地址 / 镜像</th>
							<th>状态</th>
							<th>版本</th>
							<th>凭据键</th>
							<th>操作</th>
						</tr>
					</thead>
					<tbody>
						{upstreamNames.map((name) => {
							const active = effective.get(name);
							const u = managed.get(name);
							const source = active?.source || (active ? "yaml" : "db");
							const orphanedDynamic = Boolean(
								active && source === "db" && !u && isAdmin && managedEnabled,
							);
							return (
								<tr key={name}>
									<td>
										<span className="mono">{name}</span>
									</td>
									<td>
										<Badge tone={source === "db" ? "info" : "neutral"}>
											{source === "db" ? "动态安装" : "静态配置"}
										</Badge>
									</td>
									<td>
										<Badge tone="info">
											{transportLabel(
												active?.transport ?? u?.upstream.transport,
											)}
										</Badge>
									</td>
									<td>
										{(() => {
											const target = active
												? active.endpoint || active.image
												: u?.upstream.endpoint || u?.upstream.container?.image;
											return target ? (
												<Tooltip content={target}>
													<span className="mono truncate">{target}</span>
												</Tooltip>
											) : (
												<span className="dim">—</span>
											);
										})()}
									</td>
									<td>
										{orphanedDynamic && (
											<Badge tone="warning">已删除，等待同步</Badge>
										)}
										{active && !orphanedDynamic && (
											<Badge tone="success">已生效</Badge>
										)}
										{u?.shadowed && (
											<Badge tone="warning">动态配置被覆盖</Badge>
										)}
										{!active && !u?.shadowed && (
											<Badge tone="neutral">
												{u?.enabled ? "未生效" : "已禁用"}
											</Badge>
										)}
									</td>
									<td>
										{u ? `v${u.version}` : <span className="dim">—</span>}
									</td>
									<td>
										{u?.secretKeys?.length ? (
											<Tags values={u.secretKeys} />
										) : (
											<span className="dim">—</span>
										)}
									</td>
									<td>
										{u ? (
											<span className="actions">
												<button
													type="button"
													className="ghost small"
													onClick={() => {
														setEditing(u);
														setWizardOpen(true);
													}}
												>
													编辑
												</button>
												<button
													type="button"
													className="ghost small"
													onClick={() => openHistory(u.name)}
												>
													历史
												</button>
												<button
													type="button"
													className="danger-outline small"
													onClick={() => handleDelete(u)}
												>
													删除
												</button>
											</span>
										) : (
											<span className="dim">—</span>
										)}
									</td>
								</tr>
							);
						})}
						{!upstreamNames.length && !view && !isError && (
							<SkeletonRows cols={8} rows={3} />
						)}
						{!view && isError && (
							<EmptyRow cols={8} text="加载失败，请刷新重试" />
						)}
						{!upstreamNames.length && view && (
							<EmptyRow cols={8} text="暂无上游" />
						)}
					</tbody>
				</table>
			</div>
			{wizardOpen && (
				<Suspense fallback={wizardLoading}>
					{caps ? (
						<UpstreamWizard
							open
							caps={caps}
							editing={editing}
							onClose={() => setWizardOpen(false)}
							onSaved={(saved) => {
								queryClient.setQueryData<ConfigView>(viewKey, (current) => {
									if (!current) return current;
									return {
										...current,
										dynamic: [
											...current.dynamic.filter((u) => u.name !== saved.name),
											saved,
										],
									};
								});
								void load();
							}}
						/>
					) : capsError && !capsLoading ? (
						<Modal
							open
							title={wizardTitle}
							onClose={() => setWizardOpen(false)}
						>
							<p role="alert">无法读取上游安装能力。</p>
							<RefreshButton onClick={() => void loadCaps()} label="重试" />
						</Modal>
					) : (
						wizardLoading
					)}
				</Suspense>
			)}
			<Modal
				open={generatorOpen}
				title="导出 YAML"
				wide
				onClose={() => setGeneratorOpen(false)}
			>
				{generatorOpen && (
					<Suspense fallback={<p role="status">正在加载导出表单…</p>}>
						<Generator />
					</Suspense>
				)}
			</Modal>
			<Modal
				open={Boolean(historyTarget)}
				title={`版本历史：${historyTarget ?? ""}`}
				onClose={() => setHistoryTarget(null)}
			>
				<table>
					<thead>
						<tr>
							<th>版本</th>
							<th>更新人</th>
							<th>镜像摘要</th>
							<th />
						</tr>
					</thead>
					<tbody>
						{history.map((h) => (
							<tr key={h.version}>
								<td>v{h.version}</td>
								<td>{h.updatedBy || <span className="dim">—</span>}</td>
								<td>
									{h.imageDigest ? (
										<span className="mono">
											{h.imageDigest.slice(0, 19) + "…"}
										</span>
									) : (
										<span className="dim">—</span>
									)}
								</td>
								<td>
									{historyTarget && (
										<button
											type="button"
											className="ghost small"
											onClick={() => handleRollback(historyTarget, h.version)}
										>
											回滚到此版本
										</button>
									)}
								</td>
							</tr>
						))}
					</tbody>
				</table>
			</Modal>
			<div className="card table-card">
				<div className="card-head">
					<h2>插件</h2>
				</div>
				<table>
					<thead>
						<tr>
							<th>名称</th>
							<th>类型</th>
							<th>启用</th>
						</tr>
					</thead>
					<tbody>
						{(s.plugins ?? []).map((p) => (
							<tr key={p.name}>
								<td>
									<span className="mono">{p.name}</span>
								</td>
								<td>{p.kind}</td>
								<td>
									<Badge tone={p.enabled ? "success" : "neutral"}>
										{p.enabled ? "已启用" : "未启用"}
									</Badge>
								</td>
							</tr>
						))}
						{snapshot && !s.plugins?.length && (
							<EmptyRow cols={3} text="未安装插件" />
						)}
						{!view && !isError && <SkeletonRows cols={3} rows={1} />}
						{!view && isError && (
							<EmptyRow cols={3} text="加载失败，请刷新重试" />
						)}
					</tbody>
				</table>
			</div>
		</section>
	);
}
